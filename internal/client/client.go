// Package client provides an HTTP client for the Dynatrace Account Management
// API (api.dynatrace.com) with OAuth2 client-credentials authentication,
// OpenTelemetry client spans/metrics, circuit breaker & rate limiting, and
// per-caller Bearer passthrough support.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dynatrace-account-mcp/internal/flight"
	"dynatrace-account-mcp/internal/flightrecorder"
	"dynatrace-account-mcp/internal/otel"
	"dynatrace-account-mcp/internal/resilience"
	"dynatrace-account-mcp/internal/safety"
	"dynatrace-account-mcp/internal/version"
)

// Config holds Account Management API configuration.
type Config struct {
	BaseURL                 string // default https://api.dynatrace.com
	SSOTokenURL             string // default https://sso.dynatrace.com/sso/oauth2/token
	ClientID                string
	ClientSecret            string
	AccountUUID             string
	Scopes                  string // optional space-separated; empty requests all scopes granted to the client
	Debug                   bool
	CircuitBreakerThreshold int
	CircuitBreakerCooldown  time.Duration
	RateLimitRPS            float64
}

type oauthToken struct {
	accessToken string
	expiresAt   time.Time
}

// Client handles all Account Management API requests.
type Client struct {
	httpClient  *http.Client
	cfg         Config
	userAgent   string
	oauthCached atomic.Pointer[oauthToken]
	oauthFlight flight.Group[string, string]
	breaker     *resilience.Breaker
	limiter     *resilience.Limiter
	sem         chan struct{}
}

const (
	maxResponseSize   = 10 * 1024 * 1024
	maxRetries        = 3
	retryBaseDelay    = 1 * time.Second
	maxErrorBodyBytes = 64 * 1024
	maxRetryDelay     = 30 * time.Second
	tokenSlack        = 30 * time.Second
	ssoTokenTimeout   = 30 * time.Second
	timeoutMedium     = 60 * time.Second
	timeoutSlow       = 120 * time.Second
)

var slowPaths = []string{
	"/audit/",
	"/cost",
	"/usage",
	"/rate-cards",
}

func timeoutForPath(p string) time.Duration {
	for _, sp := range slowPaths {
		if strings.Contains(p, sp) {
			return timeoutSlow
		}
	}
	return timeoutMedium
}

const defaultMaxInflight = 8

var inflightLogOnce sync.Once

func newInflightSem() chan struct{} {
	n := defaultMaxInflight
	invalid := ""
	if v := os.Getenv("DT_MAX_INFLIGHT"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			n = parsed
		} else {
			invalid = v
		}
	}
	inflightLogOnce.Do(func() {
		switch {
		case invalid != "":
			otel.Logger().Warn("DT_MAX_INFLIGHT is not a valid integer; using default",
				"raw", invalid, "default", defaultMaxInflight)
		case n <= 0:
			otel.Logger().Info("DT_MAX_INFLIGHT unbounded", "value", n)
		case n != defaultMaxInflight:
			otel.Logger().Info("DT_MAX_INFLIGHT configured", "max_inflight", n)
		}
	})
	if n <= 0 {
		return nil
	}
	return make(chan struct{}, n)
}

func isIdempotent(ctx context.Context, method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodTrace:
		return true
	case http.MethodPost:
		return safety.FromReadTool(ctx)
	}
	return false
}

func shouldRetryStatus(ctx context.Context, method string, statusCode int) bool {
	if statusCode == http.StatusTooManyRequests {
		return true
	}
	switch statusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return isIdempotent(ctx, method)
	}
	return false
}

func isTransientNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return true
	}
	return strings.Contains(err.Error(), "connection reset")
}

func retryWait(ctx context.Context, attempt int, resp *http.Response) error {
	delay := retryBaseDelay << uint(attempt)
	delay = delay/2 + time.Duration(mathrand.Int64N(int64(delay/2)+1))
	if resp != nil {
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if seconds, err := strconv.Atoi(ra); err == nil {
				if d := time.Duration(seconds) * time.Second; d > delay {
					delay = d
				}
			} else if t, err := http.ParseTime(ra); err == nil {
				if d := time.Until(t); d > delay {
					delay = d
				}
			}
		}
	}
	if delay > maxRetryDelay {
		delay = maxRetryDelay
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= delay {
		return context.DeadlineExceeded
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func readBody(resp *http.Response) ([]byte, bool, error) {
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > maxResponseSize {
		return nil, true, fmt.Errorf("response exceeds the %d MiB limit; narrow the query or page the request", maxResponseSize/(1024*1024))
	}
	return b, false, nil
}

func truncateBody(b []byte) string {
	if trimmed := bytes.TrimSpace(b); len(trimmed) > 0 && trimmed[0] == '<' {
		lower := strings.ToLower(string(trimmed[:min(len(trimmed), 32)]))
		if strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html") {
			return fmt.Sprintf("<non-JSON error page, %d bytes>", len(b))
		}
	}
	if len(b) <= maxErrorBodyBytes {
		return string(b)
	}
	return fmt.Sprintf("%s... (truncated, %d bytes total)", b[:maxErrorBodyBytes], len(b))
}

func redactPath(p string) string {
	if !strings.Contains(p, "@") && !strings.Contains(p, "%40") {
		return p
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if strings.Contains(seg, "@") || strings.Contains(seg, "%40") {
			parts[i] = "{email}"
		}
	}
	return strings.Join(parts, "/")
}

func checkSafePath(rawPath string) error {
	if rawPath == "" || rawPath[0] != '/' {
		return fmt.Errorf("invalid API path %q: must start with '/'", rawPath)
	}
	if strings.Contains(rawPath, `\`) {
		return fmt.Errorf("invalid API path %q: backslash is not permitted", rawPath)
	}
	if strings.ContainsRune(rawPath, '#') {
		return fmt.Errorf("invalid API path %q: URL fragment '#' is not permitted", rawPath)
	}
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] < 0x20 || rawPath[i] == 0x7f {
			return fmt.Errorf("invalid API path: control characters are not permitted")
		}
	}
	pathOnly := rawPath
	if q := strings.IndexByte(pathOnly, '?'); q >= 0 {
		pathOnly = pathOnly[:q]
	}
	for seg := range strings.SplitSeq(pathOnly, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("invalid API path %q: relative path traversal is not permitted", rawPath)
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			if decoded == ".." || decoded == "." || strings.Contains(decoded, "/") || strings.Contains(decoded, `\`) {
				return fmt.Errorf("invalid API path %q: encoded path traversal is not permitted", rawPath)
			}
		}
	}
	if cleaned := path.Clean(pathOnly); strings.HasPrefix(cleaned, "/..") {
		return fmt.Errorf("invalid API path %q: normalized path escapes root", rawPath)
	}
	return nil
}

const responseHeaderTimeout = timeoutSlow + 30*time.Second

func newHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     120 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ResponseHeaderTimeout: responseHeaderTimeout,
		ForceAttemptHTTP2:     true,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 100,
			SendPingTimeout:      15 * time.Second,
			PingTimeout:          15 * time.Second,
		},
	}
	return &http.Client{
		Transport: otel.WrapTransport(transport),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if len(via) > 0 && (!strings.EqualFold(req.URL.Host, via[0].URL.Host) || !strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme)) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

// NewClient creates a new Account Management API client.
func NewClient(cfg Config) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://api.dynatrace.com"
	}
	cfg.BaseURL = strings.TrimSuffix(cfg.BaseURL, "/")
	if cfg.SSOTokenURL == "" {
		cfg.SSOTokenURL = "https://sso.dynatrace.com/sso/oauth2/token"
	}
	return &Client{
		httpClient: newHTTPClient(),
		cfg:        cfg,
		userAgent:  "dynatrace-account-mcp/" + version.Short(),
		breaker: resilience.NewBreaker(
			cfg.CircuitBreakerThreshold,
			cfg.CircuitBreakerCooldown,
			func() {
				otel.RecordCircuitBreakerTrip(context.Background())
				flightrecorder.Snapshot("circuit_breaker_open")
			},
		),
		limiter: resilience.NewLimiter(cfg.RateLimitRPS, 0),
		sem:     newInflightSem(),
	}
}

// AccountUUID returns the configured account UUID.
func (c *Client) AccountUUID() string { return c.cfg.AccountUUID }

func (c *Client) send(ctx context.Context, req *http.Request) (*http.Response, error) {
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	if c.sem != nil {
		select {
		case c.sem <- struct{}{}:
			defer func() { <-c.sem }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var done func(healthy, canceled bool)
	if c.breaker != nil {
		var err error
		done, err = c.breaker.AllowCancelable()
		if err != nil {
			return nil, err
		}
	}
	resp, err := c.httpClient.Do(req)
	if done != nil {
		canceled := err != nil && ctx.Err() != nil
		healthy := err == nil && resp != nil && resp.StatusCode < 500
		done(healthy, canceled)
	}
	return resp, err
}

func (c *Client) bearer(ctx context.Context, staleToken string) (string, error) {
	if userTok := UserBearerTokenFromContext(ctx); userTok != "" {
		return userTok, nil
	}
	if c.cfg.ClientID == "" || c.cfg.ClientSecret == "" {
		return "", errors.New("Account Management OAuth credentials are not configured: set DT_OAUTH_CLIENT_ID and DT_OAUTH_CLIENT_SECRET (create an OAuth client under Account Management > Identity & access management > OAuth clients), plus DT_ACCOUNT_UUID")
	}
	if cur := c.oauthCached.Load(); cur != nil && cur.accessToken != "" &&
		cur.accessToken != staleToken && time.Now().Before(cur.expiresAt.Add(-tokenSlack)) {
		return cur.accessToken, nil
	}

	tok, err, _ := c.oauthFlight.Do(ctx, "oauth:"+staleToken, func(flightCtx context.Context) (string, error) {
		if cur := c.oauthCached.Load(); cur != nil && cur.accessToken != "" &&
			cur.accessToken != staleToken && time.Now().Before(cur.expiresAt.Add(-tokenSlack)) {
			return cur.accessToken, nil
		}

		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("client_id", c.cfg.ClientID)
		form.Set("client_secret", c.cfg.ClientSecret)
		if c.cfg.Scopes != "" {
			form.Set("scope", c.cfg.Scopes)
		}
		if c.cfg.AccountUUID != "" {
			form.Set("resource", "urn:dtaccount:"+c.cfg.AccountUUID)
		}

		fetchCtx, cancel := context.WithTimeout(flightCtx, ssoTokenTimeout)
		defer cancel()

		req, err := http.NewRequestWithContext(fetchCtx, http.MethodPost, c.cfg.SSOTokenURL,
			strings.NewReader(form.Encode()))
		if err != nil {
			return "", fmt.Errorf("building token request: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", c.userAgent)
		req.Header.Set("Dt-External-Source", c.userAgent)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("token request failed: %w", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode >= 400 {
			return "", fmt.Errorf("SSO token endpoint returned %d: %s", resp.StatusCode, truncateBody(body))
		}
		var parsed struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil || parsed.AccessToken == "" {
			return "", fmt.Errorf("SSO token response %d had no access_token (content-type %q, %d bytes)",
				resp.StatusCode, resp.Header.Get("Content-Type"), len(body))
		}
		if parsed.ExpiresIn <= 0 {
			parsed.ExpiresIn = 300
		}
		c.oauthCached.Store(&oauthToken{
			accessToken: parsed.AccessToken,
			expiresAt:   time.Now().Add(time.Duration(parsed.ExpiresIn) * time.Second),
		})
		if c.cfg.Debug {
			otel.Logger().DebugContext(fetchCtx, "fetched OAuth token", "expires_in_sec", parsed.ExpiresIn)
		}
		return parsed.AccessToken, nil
	})
	return tok, err
}

// Request makes an authenticated HTTP request to the Account Management API.
func (c *Client) Request(ctx context.Context, method, reqPath string, params url.Values, body any) ([]byte, error) {
	if err := checkSafePath(reqPath); err != nil {
		return nil, err
	}
	if err := safety.Guard(ctx, method, reqPath); err != nil {
		return nil, err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeoutForPath(reqPath))
		defer cancel()
	}

	u, err := url.Parse(c.cfg.BaseURL + reqPath)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if len(params) > 0 {
		u.RawQuery = params.Encode()
	}

	var bodyBytes []byte
	if body != nil {
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
	}

	usingUserBearer := UserBearerTokenFromContext(ctx) != ""
	token, err := c.bearer(ctx, "")
	if err != nil {
		return nil, err
	}

	tmpl, family := otel.Template(method, reqPath)
	ri := otel.RequestInfo{Template: tmpl, Family: family}

	start := time.Now()
	var respBody []byte
	var statusCode int
	var truncated bool
	renewedOn401 := false
	attempts := 0
	for attempt := 0; attempt <= maxRetries; attempt++ {
		attempts++
		ri.Attempt = attempt
		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		reqCtx := otel.WithRequestInfo(ctx, ri)
		req, err := http.NewRequestWithContext(reqCtx, method, u.String(), bodyReader)
		if err != nil {
			return nil, fmt.Errorf("failed to create request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, */*;q=0.8")
		req.Header.Set("User-Agent", c.userAgent)
		req.Header.Set("Dt-External-Source", c.userAgent)

		resp, err := c.send(reqCtx, req)
		if err != nil {
			if attempt < maxRetries && isIdempotent(ctx, method) && isTransientNetworkError(err) {
				if waitErr := retryWait(ctx, attempt, nil); waitErr == nil {
					continue
				}
			}
			otel.RecordHTTPOutcome(ctx, ri, 0, 0, false, attempts-1)
			return nil, fmt.Errorf("request failed: %w", err)
		}
		respBody, truncated, err = readBody(resp)
		statusCode = resp.StatusCode
		if err != nil {
			otel.RecordHTTPOutcome(ctx, ri, statusCode, len(respBody), truncated, attempts-1)
			return nil, fmt.Errorf("failed to read response: %w", err)
		}

		if statusCode == http.StatusUnauthorized && !renewedOn401 && !usingUserBearer {
			renewedOn401 = true
			if token, err = c.bearer(ctx, token); err != nil {
				return nil, err
			}
			attempt--
			continue
		}
		if !shouldRetryStatus(ctx, method, statusCode) || attempt == maxRetries {
			break
		}
		if err := retryWait(ctx, attempt, resp); err != nil {
			otel.RecordHTTPOutcome(ctx, ri, statusCode, len(respBody), truncated, attempts-1)
			return nil, fmt.Errorf("%s %s: gave up after %d attempt(s), last status %d: %w",
				method, redactPath(reqPath), attempts, statusCode, err)
		}
	}

	otel.RecordHTTPOutcome(ctx, ri, statusCode, len(respBody), truncated, attempts-1)

	if c.cfg.Debug {
		otel.Logger().DebugContext(ctx, "dynatrace-account request",
			"method", method,
			"path", redactPath(reqPath),
			"status", statusCode,
			"duration", time.Since(start).Round(time.Millisecond).String(),
			"attempts", attempts,
		)
	}

	if statusCode >= 400 {
		var apiErr APIError
		if err := json.Unmarshal(respBody, &apiErr); err == nil && apiErr.ErrorInfo.Message != "" {
			apiErr.Status = statusCode
			return nil, &apiErr
		}
		return nil, fmt.Errorf("API error %d: %s", statusCode, truncateBody(respBody))
	}
	return respBody, nil
}

func (c *Client) GET(ctx context.Context, path string, params url.Values) ([]byte, error) {
	return c.Request(ctx, http.MethodGet, path, params, nil)
}

func (c *Client) POST(ctx context.Context, path string, params url.Values, body any) ([]byte, error) {
	return c.Request(ctx, http.MethodPost, path, params, body)
}

func (c *Client) PUT(ctx context.Context, path string, params url.Values, body any) ([]byte, error) {
	return c.Request(ctx, http.MethodPut, path, params, body)
}

func (c *Client) DELETE(ctx context.Context, path string, params url.Values) ([]byte, error) {
	return c.Request(ctx, http.MethodDelete, path, params, nil)
}

func (c *Client) DELETEWithBody(ctx context.Context, path string, params url.Values, body any) ([]byte, error) {
	return c.Request(ctx, http.MethodDelete, path, params, body)
}
