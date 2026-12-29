// Package httpauth implements Zero-Trust Streamable HTTP authentication using
// the official MCP Go SDK auth & oauthex packages:
//   - Constant-time static Bearer token verification (MCP_HTTP_BEARER_TOKEN)
//   - OIDC / JWKS (RS256/RS384/RS512, ES256/ES384, EdDSA) & HS256 JWT verification
//     with UserID session-hijack binding (MCP_OIDC_ISSUER_URL / MCP_OIDC_JWKS_URL / MCP_JWT_HS256_SECRET)
//   - Per-caller Dynatrace token passthrough (MCP_PASSTHROUGH_BEARER)
//   - SEP-990 / RFC 8693 Enterprise Token Exchange via oauthex.ExchangeToken
//     (MCP_TOKEN_EXCHANGE_URL)
//   - RFC 9728 OAuth 2.0 Protected Resource Metadata (/.well-known/oauth-protected-resource)
package httpauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"dynatrace-account-mcp/internal/client"
	"dynatrace-account-mcp/internal/config"
	"dynatrace-account-mcp/internal/flight"
	"dynatrace-account-mcp/internal/lru"
	"dynatrace-account-mcp/internal/otel"
)

// Bundle holds the compiled HTTP auth middleware and optional RFC 9728
// Protected Resource Metadata handler (`/.well-known/oauth-protected-resource`).
type Bundle struct {
	Middleware      func(http.Handler) http.Handler
	MetadataHandler http.Handler
}

// Build constructs the HTTP auth middleware and RFC 9728 metadata handler for cfg.
func Build(cfg *config.Config) (*Bundle, error) {
	if cfg == nil || !cfg.HasHTTPAuth() {
		return &Bundle{}, nil
	}

	metaURL := strings.TrimSpace(cfg.ResourceMetadataURL)
	var metaHandler http.Handler
	if cfg.PublicURL != "" || cfg.OIDCIssuerURL != "" || metaURL != "" {
		resID := cfg.PublicURL
		if resID == "" {
			resID = "dynatrace-account-mcp"
		}
		var authServers []string
		if cfg.OIDCIssuerURL != "" {
			authServers = []string{cfg.OIDCIssuerURL}
		}
		prm := &oauthex.ProtectedResourceMetadata{
			Resource:               resID,
			ResourceName:           "Dynatrace Account Management MCP Server",
			AuthorizationServers:   authServers,
			ScopesSupported:        cfg.RequiredScopes,
			BearerMethodsSupported: []string{"header"},
		}
		metaHandler = auth.ProtectedResourceMetadataHandler(prm)
		if metaURL == "" && cfg.PublicURL != "" {
			metaURL = strings.TrimRight(cfg.PublicURL, "/") + "/.well-known/oauth-protected-resource"
		}
	}

	var jwks *jwksCache
	if cfg.OIDCIssuerURL != "" || cfg.OIDCJWKSURL != "" {
		jwks = newJWKSCache(cfg.OIDCIssuerURL, cfg.OIDCJWKSURL)
	}

	var exchanger *tokenExchanger
	if cfg.TokenExchangeURL != "" {
		exchanger = newTokenExchanger(cfg)
	}

	staticHash := sha256.Sum256([]byte(cfg.HTTPBearerToken))
	hasStatic := strings.TrimSpace(cfg.HTTPBearerToken) != ""
	hasJWT := jwks != nil || strings.TrimSpace(cfg.JWTHS256Secret) != ""

	verifier := func(ctx context.Context, rawToken string, _ *http.Request) (*auth.TokenInfo, error) {
		rawToken = strings.TrimSpace(rawToken)
		if rawToken == "" {
			return nil, fmt.Errorf("%w: empty token", auth.ErrInvalidToken)
		}

		// 1. Static shared Bearer token (constant-time SHA-256 comparison).
		if hasStatic {
			got := sha256.Sum256([]byte(rawToken))
			if subtle.ConstantTimeCompare(got[:], staticHash[:]) == 1 {
				return &auth.TokenInfo{
					UserID:     "static-bearer",
					Expiration: time.Now().Add(24 * time.Hour),
					Scopes:     cfg.RequiredScopes,
				}, nil
			}
			if !hasJWT && !cfg.PassthroughBearer {
				return nil, fmt.Errorf("%w: invalid bearer token", auth.ErrInvalidToken)
			}
		}

		// 2. OIDC / JWKS / HS256 JWT verification.
		if hasJWT && strings.Count(rawToken, ".") == 2 {
			ti, err := verifyJWT(ctx, rawToken, cfg, jwks)
			if err == nil {
				if exchanger != nil {
					dtTok, exErr := exchanger.exchange(ctx, rawToken)
					if exErr != nil {
						return nil, fmt.Errorf("%w: token exchange failed: %s", auth.ErrInvalidToken, otel.Redact(exErr.Error()))
					}
					if ti.Extra == nil {
						ti.Extra = make(map[string]any, 1)
					}
					ti.Extra["dt_bearer"] = dtTok
				} else if cfg.PassthroughBearer {
					if ti.Extra == nil {
						ti.Extra = make(map[string]any, 1)
					}
					ti.Extra["dt_bearer"] = rawToken
				}
				return ti, nil
			}
			if !cfg.PassthroughBearer {
				return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
			}
		}

		// 3. Per-caller Dynatrace token passthrough (e.g. dt0c01.* Platform Token
		// or Dynatrace OAuth access token). UserID is bound to the token's
		// SHA-256 fingerprint so StreamableHTTPHandler prevents cross-user
		// Mcp-Session-Id hijacking.
		if cfg.PassthroughBearer {
			if !looksPlausibleBearer(rawToken) {
				return nil, fmt.Errorf("%w: malformed passthrough token", auth.ErrInvalidToken)
			}
			sum := sha256.Sum256([]byte(rawToken))
			uid := "dtuser:" + hex.EncodeToString(sum[:12])
			dtTok := rawToken
			if exchanger != nil {
				var exErr error
				dtTok, exErr = exchanger.exchange(ctx, rawToken)
				if exErr != nil {
					return nil, fmt.Errorf("%w: token exchange failed: %s", auth.ErrInvalidToken, otel.Redact(exErr.Error()))
				}
			}
			return &auth.TokenInfo{
				UserID:     uid,
				Expiration: time.Now().Add(time.Hour),
				Scopes:     cfg.RequiredScopes,
				Extra:      map[string]any{"dt_bearer": dtTok},
			}, nil
		}

		return nil, fmt.Errorf("%w: unauthorized", auth.ErrInvalidToken)
	}

	opts := &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: metaURL,
		Scopes:              cfg.RequiredScopes,
	}
	sdkMiddleware := auth.RequireBearerToken(verifier, opts)

	mw := func(next http.Handler) http.Handler {
		authed := sdkMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ti := auth.TokenInfoFromContext(r.Context()); ti != nil && ti.Extra != nil {
				if dtTok, _ := ti.Extra["dt_bearer"].(string); dtTok != "" {
					r = r.WithContext(client.WithUserBearerToken(r.Context(), dtTok))
				}
			}
			next.ServeHTTP(w, r)
		}))

		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			iw := &challengeEnsureWriter{ResponseWriter: w}
			authed.ServeHTTP(iw, r)
		})
	}

	return &Bundle{
		Middleware:      mw,
		MetadataHandler: metaHandler,
	}, nil
}

// RequireStaticBearer returns a standalone middleware enforcing a single
// constant-time static Bearer token via go-sdk's auth.RequireBearerToken.
func RequireStaticBearer(token string, next http.Handler) http.Handler {
	b, _ := Build(&config.Config{HTTPBearerToken: token})
	if b == nil || b.Middleware == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		})
	}
	return b.Middleware(next)
}

// challengeEnsureWriter guarantees RFC 6750 compliance: when RequireBearerToken
// writes 401 without ResourceMetadataURL/Scopes configured, it still includes
// `WWW-Authenticate: Bearer realm="mcp"`.
type challengeEnsureWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *challengeEnsureWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		if code == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *challengeEnsureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func looksPlausibleBearer(tok string) bool {
	if len(tok) < 16 || len(tok) > 8192 {
		return false
	}
	return !strings.ContainsAny(tok, " \t\r\n")
}

// ==================== JWT & JWKS Verification ====================

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func verifyJWT(ctx context.Context, raw string, cfg *config.Config, jwks *jwksCache) (*auth.TokenInfo, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid JWT compact serialization")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid JWT header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("invalid JWT header JSON")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid JWT payload encoding")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid JWT signature encoding")
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSignature(ctx, hdr, signingInput, sigBytes, cfg, jwks); err != nil {
		return nil, err
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("invalid JWT claims JSON")
	}

	now := time.Now()
	const skew = 30 * time.Second

	expUnix, ok := numericClaim(claims["exp"])
	if !ok {
		return nil, errors.New("JWT missing required exp claim")
	}
	exp := time.Unix(expUnix, 0)
	if now.After(exp.Add(skew)) {
		return nil, errors.New("JWT expired")
	}
	if nbfUnix, hasNbf := numericClaim(claims["nbf"]); hasNbf {
		if now.Add(skew).Before(time.Unix(nbfUnix, 0)) {
			return nil, errors.New("JWT not yet valid (nbf)")
		}
	}

	if wantIss := strings.TrimSpace(cfg.OIDCIssuerURL); wantIss != "" {
		gotIss, _ := claims["iss"].(string)
		if strings.TrimRight(gotIss, "/") != strings.TrimRight(wantIss, "/") {
			return nil, fmt.Errorf("JWT issuer mismatch: got %q", gotIss)
		}
	}
	if wantAud := strings.TrimSpace(cfg.OIDCAudience); wantAud != "" {
		if !audMatches(claims["aud"], wantAud) {
			return nil, errors.New("JWT audience mismatch")
		}
	}

	sub, _ := claims["sub"].(string)
	if sub == "" {
		sub, _ = claims["client_id"].(string)
	}
	if sub == "" {
		return nil, errors.New("JWT missing sub/client_id claim")
	}

	scopes := extractScopes(claims)
	// Return actual Expiration (adjusted if within skew window so go-sdk's
	// strict Before(time.Now()) check aligns with our clock-skew tolerance).
	effectiveExp := exp
	if effectiveExp.Before(now) && now.Before(exp.Add(skew)) {
		effectiveExp = now.Add(5 * time.Second)
	}

	return &auth.TokenInfo{
		UserID:     sub,
		Expiration: effectiveExp,
		Scopes:     scopes,
	}, nil
}

func verifyJWTSignature(ctx context.Context, hdr jwtHeader, signingInput, sig []byte, cfg *config.Config, jwks *jwksCache) error {
	switch hdr.Alg {
	case "HS256":
		secret := strings.TrimSpace(cfg.JWTHS256Secret)
		if secret == "" {
			return errors.New("HS256 token rejected: MCP_JWT_HS256_SECRET not configured")
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(signingInput)
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return errors.New("invalid HS256 signature")
		}
		return nil

	case "RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA":
		if jwks == nil {
			return fmt.Errorf("%s token rejected: JWKS not configured", hdr.Alg)
		}
		pub, err := jwks.lookupKey(ctx, hdr.Kid)
		if err != nil {
			return err
		}
		return verifyAsymmetric(hdr.Alg, pub, signingInput, sig)

	default:
		return fmt.Errorf("unsupported JWT alg %q", hdr.Alg)
	}
}

func verifyAsymmetric(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("JWK is not an RSA key")
		}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rk, crypto.SHA256, sum[:], sig)
	case "RS384":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("JWK is not an RSA key")
		}
		sum := sha512.Sum384(signingInput)
		return rsa.VerifyPKCS1v15(rk, crypto.SHA384, sum[:], sig)
	case "RS512":
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("JWK is not an RSA key")
		}
		sum := sha512.Sum512(signingInput)
		return rsa.VerifyPKCS1v15(rk, crypto.SHA512, sum[:], sig)
	case "ES256":
		ek, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return errors.New("invalid ES256 key or signature length")
		}
		sum := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ek, sum[:], r, s) {
			return errors.New("invalid ES256 signature")
		}
		return nil
	case "ES384":
		ek, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 96 {
			return errors.New("invalid ES384 key or signature length")
		}
		sum := sha512.Sum384(signingInput)
		r := new(big.Int).SetBytes(sig[:48])
		s := new(big.Int).SetBytes(sig[48:])
		if !ecdsa.Verify(ek, sum[:], r, s) {
			return errors.New("invalid ES384 signature")
		}
		return nil
	case "EdDSA":
		edk, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("JWK is not an Ed25519 key")
		}
		if !ed25519.Verify(edk, signingInput, sig) {
			return errors.New("invalid EdDSA signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
}

func numericClaim(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

func audMatches(raw any, want string) bool {
	switch a := raw.(type) {
	case string:
		return a == want
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func extractScopes(claims map[string]any) []string {
	var scopes []string
	if s, ok := claims["scope"].(string); ok {
		scopes = append(scopes, strings.Fields(s)...)
	}
	if scp, ok := claims["scp"].([]any); ok {
		for _, item := range scp {
			if s, ok := item.(string); ok && s != "" && !slices.Contains(scopes, s) {
				scopes = append(scopes, s)
			}
		}
	}
	return scopes
}

// ==================== JWKS Discovery & Rotation Cache ====================

type jwksCache struct {
	issuerURL     string
	jwksURL       string
	httpClient    *http.Client
	refreshFlight flight.Group[string, struct{}]

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	singleKey crypto.PublicKey
	fetchedAt time.Time
}

func newJWKSCache(issuerURL, jwksURL string) *jwksCache {
	return &jwksCache{
		issuerURL:  strings.TrimRight(issuerURL, "/"),
		jwksURL:    strings.TrimSpace(jwksURL),
		httpClient: &http.Client{Timeout: 10 * time.Second},
		keys:       make(map[string]crypto.PublicKey),
	}
}

func (c *jwksCache) lookupKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	if time.Since(c.fetchedAt) < 15*time.Minute {
		if pub := c.matchLocked(kid); pub != nil {
			c.mu.Unlock()
			return pub, nil
		}
	}
	// Rate-limit forced JWKS refreshes on unknown kid to at most once per 10s.
	canRefresh := time.Since(c.fetchedAt) > 10*time.Second || c.fetchedAt.IsZero()
	c.mu.Unlock()

	if canRefresh {
		_, err, _ := c.refreshFlight.Do(ctx, "jwks", func(flightCtx context.Context) (struct{}, error) {
			c.mu.Lock()
			if !c.fetchedAt.IsZero() && time.Since(c.fetchedAt) <= 10*time.Second {
				c.mu.Unlock()
				return struct{}{}, nil
			}
			c.mu.Unlock()
			return struct{}{}, c.refresh(flightCtx)
		})
		if err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if pub := c.matchLocked(kid); pub != nil {
		return pub, nil
	}
	return nil, fmt.Errorf("signing key %q not found in JWKS", kid)
}

func (c *jwksCache) matchLocked(kid string) crypto.PublicKey {
	if kid != "" {
		return c.keys[kid]
	}
	return c.singleKey
}

func (c *jwksCache) refresh(ctx context.Context) error {
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	targetURL := c.jwksURL
	if targetURL == "" {
		discURL := c.issuerURL + "/.well-known/openid-configuration"
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, discURL, nil)
		if err != nil {
			return fmt.Errorf("oidc discovery request: %w", err)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("oidc discovery fetch: %w", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("oidc discovery HTTP %d", resp.StatusCode)
		}
		var doc struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || doc.JWKSURI == "" {
			return errors.New("oidc discovery missing jwks_uri")
		}
		targetURL = doc.JWKSURI
	}

	req, err := http.NewRequestWithContext(rctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return fmt.Errorf("jwks request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("jwks fetch: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks HTTP %d", resp.StatusCode)
	}

	var set struct {
		Keys []jwkEntry `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return fmt.Errorf("parse jwks: %w", err)
	}

	parsed := make(map[string]crypto.PublicKey, len(set.Keys))
	var first crypto.PublicKey
	for _, k := range set.Keys {
		pub, err := k.publicKey()
		if err != nil {
			continue
		}
		if first == nil {
			first = pub
		}
		if k.Kid != "" {
			parsed[k.Kid] = pub
		}
	}
	if len(parsed) == 0 && first == nil {
		return errors.New("jwks contained zero usable signing keys")
	}

	c.mu.Lock()
	c.jwksURL = targetURL
	c.keys = parsed
	if len(set.Keys) == 1 {
		c.singleKey = first
	} else {
		c.singleKey = nil
	}
	c.fetchedAt = time.Now()
	c.mu.Unlock()
	return nil
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (k jwkEntry) publicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 {
			return nil, errors.New("invalid RSA JWK")
		}
		eInt := int(new(big.Int).SetBytes(eb).Int64())
		if eInt <= 1 {
			return nil, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eInt}, nil

	case "EC":
		xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil {
			return nil, errors.New("invalid EC JWK")
		}
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		pub := &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
		if _, err := pub.ECDH(); err != nil {
			return nil, errors.New("invalid EC JWK point")
		}
		return pub, nil

	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 JWK")
		}
		return ed25519.PublicKey(xb), nil

	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}

// ==================== SEP-990 / RFC 8693 Token Exchange ====================

const maxExchangedTokens = 2048

type tokenExchanger struct {
	endpoint     string
	clientID     string
	clientSecret string
	audience     string
	resource     string
	scopes       []string
	httpClient   *http.Client

	cache       *lru.Cache[string, string]
	flightGroup flight.Group[string, string]
}

func newTokenExchanger(cfg *config.Config) *tokenExchanger {
	return &tokenExchanger{
		endpoint:     cfg.TokenExchangeURL,
		clientID:     cfg.TokenExchangeClientID,
		clientSecret: cfg.TokenExchangeClientSecret,
		audience:     cfg.TokenExchangeAudience,
		resource:     cfg.GetAppsURL(),
		scopes:       cfg.TokenExchangeScopes,
		httpClient:   &http.Client{Timeout: 15 * time.Second},
		cache:        lru.New[string, string](maxExchangedTokens),
	}
}

func (e *tokenExchanger) exchange(ctx context.Context, subjectToken string) (string, error) {
	sum := sha256.Sum256([]byte(subjectToken))
	key := hex.EncodeToString(sum[:16])

	if cached, ok := e.cache.Get(key); ok {
		return cached, nil
	}

	tok, err, _ := e.flightGroup.Do(ctx, key, func(flightCtx context.Context) (string, error) {
		if cached, ok := e.cache.Get(key); ok {
			return cached, nil
		}

		aud := e.audience
		if aud == "" {
			aud = e.resource
		}

		exTok, exErr := oauthex.ExchangeToken(flightCtx, e.endpoint, &oauthex.TokenExchangeRequest{
			RequestedTokenType: "urn:ietf:params:oauth:token-type:access_token",
			Audience:           aud,
			Resource:           e.resource,
			Scope:              e.scopes,
			SubjectToken:       subjectToken,
			SubjectTokenType:   oauthex.TokenTypeIDToken,
		}, &oauthex.ClientCredentials{
			ClientID:         e.clientID,
			ClientSecretAuth: &oauthex.ClientSecretAuth{ClientSecret: e.clientSecret},
		}, e.httpClient)
		if exErr != nil {
			return "", exErr
		}
		exp := exTok.Expiry
		if exp.IsZero() {
			exp = time.Now().Add(5 * time.Minute)
		} else {
			exp = exp.Add(-30 * time.Second)
		}
		if time.Now().Before(exp) {
			e.cache.PutWithExpiry(key, exTok.AccessToken, exp)
		}
		return exTok.AccessToken, nil
	})
	return tok, err
}
