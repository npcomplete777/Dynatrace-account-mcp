package httpauth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/client"
	"dynatrace-account-mcp/internal/config"
	"dynatrace-account-mcp/internal/httpauth"
	"dynatrace-account-mcp/internal/safety"
)

func TestOIDCJWKSVerificationScopesAndSessionHijackPrevention(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	var idpURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   idpURL,
				"jwks_uri": idpURL + "/keys",
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					rsaJWK("rsa-1", &rsaPriv.PublicKey),
					ecP256JWK("ec-1", &ecPriv.PublicKey),
					ed25519JWK("ed-1", edPub),
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	cfg := &config.Config{
		BaseURL:        "https://abc12345.apps.dynatrace.com",
		PublicURL:      "https://mcp.internal.example.com",
		OIDCIssuerURL:  idpURL,
		OIDCAudience:   "dynatrace-mcp",
		RequiredScopes: []string{"mcp:tools"},
	}

	bundle, err := httpauth.Build(cfg)
	if err != nil {
		t.Fatalf("httpauth.Build: %v", err)
	}
	if bundle.MetadataHandler == nil {
		t.Fatal("expected RFC 9728 MetadataHandler when PublicURL/OIDCIssuerURL is set")
	}

	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "auth-test", Version: "4.0.0"}, nil)
	safety.AddTool(mcpSrv, &mcp.Tool{
		Name:        "ping",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil, nil
	})
	streamHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv }, nil)

	mux := http.NewServeMux()
	mux.Handle("/.well-known/oauth-protected-resource", bundle.MetadataHandler)
	mux.Handle("/mcp", bundle.Middleware(streamHandler))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. RFC 9728 Protected Resource Metadata works unauthenticated.
	metaResp, err := http.Get(srv.URL + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatalf("GET metadata: %v", err)
	}
	defer metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusOK {
		t.Fatalf("metadata status = %d, want 200", metaResp.StatusCode)
	}
	var prm map[string]any
	if err := json.NewDecoder(metaResp.Body).Decode(&prm); err != nil {
		t.Fatalf("decode prm: %v", err)
	}
	if prm["resource"] != "https://mcp.internal.example.com" {
		t.Errorf("prm.resource = %v", prm["resource"])
	}

	// 2. Unauthenticated request returns 401 with resource_metadata in WWW-Authenticate.
	unauthResp, err := http.Post(srv.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("unauth POST: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", unauthResp.StatusCode)
	}
	if !strings.Contains(unauthResp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Errorf("WWW-Authenticate missing resource_metadata: %q", unauthResp.Header.Get("WWW-Authenticate"))
	}

	// 3. Valid JWT missing required scope -> 403 Insufficient Scope!
	noScopeTok := signRS256(t, rsaPriv, "rsa-1", map[string]any{
		"iss":   idpURL,
		"aud":   "dynatrace-mcp",
		"sub":   "alice@example.com",
		"scope": "profile email",
		"exp":   time.Now().Add(10 * time.Minute).Unix(),
	})
	status := postWithBearer(t, srv.URL+"/mcp", noScopeTok, "", `{}`)
	if status != http.StatusForbidden {
		t.Fatalf("missing scope status = %d, want 403", status)
	}

	// 4. Expired JWT -> 401 Unauthorized.
	expiredTok := signRS256(t, rsaPriv, "rsa-1", map[string]any{
		"iss":   idpURL,
		"aud":   "dynatrace-mcp",
		"sub":   "alice@example.com",
		"scope": "mcp:tools",
		"exp":   time.Now().Add(-5 * time.Minute).Unix(),
	})
	if st := postWithBearer(t, srv.URL+"/mcp", expiredTok, "", `{}`); st != http.StatusUnauthorized {
		t.Fatalf("expired token status = %d, want 401", st)
	}

	// 5. RS256, ES256, and EdDSA tokens all authenticate real MCP ClientSessions,
	// AND User B is blocked from hijacking User A's Mcp-Session-Id!
	aliceTok := signRS256(t, rsaPriv, "rsa-1", map[string]any{
		"iss":   idpURL,
		"aud":   "dynatrace-mcp",
		"sub":   "alice@example.com",
		"scope": "mcp:tools",
		"exp":   time.Now().Add(10 * time.Minute).Unix(),
	})
	bobES256Tok := signES256(t, ecPriv, "ec-1", map[string]any{
		"iss": idpURL,
		"aud": []string{"other", "dynatrace-mcp"},
		"sub": "bob@example.com",
		"scp": []string{"mcp:tools"},
		"exp": time.Now().Add(10 * time.Minute).Unix(),
	})
	carolEdTok := signEdDSA(t, edPriv, "ed-1", map[string]any{
		"iss":   idpURL,
		"aud":   "dynatrace-mcp",
		"sub":   "carol@example.com",
		"scope": "mcp:tools",
		"exp":   time.Now().Add(10 * time.Minute).Unix(),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	aliceSession, err := mcp.NewClient(&mcp.Implementation{Name: "alice", Version: "1"}, nil).Connect(
		ctx, &mcp.StreamableClientTransport{
			Endpoint:   srv.URL + "/mcp",
			HTTPClient: bearerHTTPClient(aliceTok),
		}, nil,
	)
	if err != nil {
		t.Fatalf("Alice RS256 connect: %v", err)
	}
	defer aliceSession.Close()

	// Verify ES256 and EdDSA sessions also connect and call ping cleanly!
	for name, tok := range map[string]string{"bob-es256": bobES256Tok, "carol-eddsa": carolEdTok} {
		sess, cerr := mcp.NewClient(&mcp.Implementation{Name: name, Version: "1"}, nil).Connect(
			ctx, &mcp.StreamableClientTransport{
				Endpoint:   srv.URL + "/mcp",
				HTTPClient: bearerHTTPClient(tok),
			}, nil,
		)
		if cerr != nil {
			t.Fatalf("%s connect failed: %v", name, cerr)
		}
		res, terr := sess.CallTool(ctx, &mcp.CallToolParams{Name: "ping"})
		_ = sess.Close()
		if terr != nil || res.IsError {
			t.Fatalf("%s CallTool(ping) failed: %v", name, terr)
		}
	}

	// Session hijack test: Bob tries to send a JSON-RPC request carrying Alice's Mcp-Session-Id!
	aliceSessID := aliceSession.ID()
	if aliceSessID == "" {
		t.Fatal("expected non-empty Mcp-Session-Id for Alice")
	}
	hijackStatus := postWithBearer(t, srv.URL+"/mcp", bobES256Tok, aliceSessID,
		`{"jsonrpc":"2.0","id":99,"method":"tools/list"}`)
	if hijackStatus == http.StatusOK {
		t.Fatalf("SECURITY FAILURE: Bob hijacked Alice's Mcp-Session-Id %q (got HTTP 200)", aliceSessID)
	}
}

func TestPassthroughBearerAndRFC8693TokenExchange(t *testing.T) {
	var (
		mu               sync.Mutex
		seenUpstreamAuth []string
	)
	upstreamDT := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenUpstreamAuth = append(seenUpstreamAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"buckets":[]}`))
	}))
	defer upstreamDT.Close()

	// Part A: Direct MCP_PASSTHROUGH_BEARER forwards each caller's own token to Dynatrace!
	passCfg := &config.Config{
		BaseURL:           upstreamDT.URL,
		PassthroughBearer: true,
	}
	dtClient := client.NewClient(client.Config{BaseURL: upstreamDT.URL})
	passBundle, err := httpauth.Build(passCfg)
	if err != nil {
		t.Fatalf("httpauth.Build(passthrough): %v", err)
	}
	passSrv := mcp.NewServer(&mcp.Implementation{Name: "pass", Version: "4.0.0"}, nil)
	safety.AddTool(passSrv, &mcp.Tool{
		Name:        "buckets",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		body, gerr := dtClient.GET(ctx, "/ref/v1/time-zones", nil)
		if gerr != nil {
			return nil, nil, gerr
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(body)}}}, nil, nil
	})
	passHTTP := httptest.NewServer(passBundle.Middleware(
		mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return passSrv }, nil),
	))
	defer passHTTP.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	userATok := "dt0c01.USERA11111111111.SECRETAAAAAA"
	userBTok := "dt0c01.USERB22222222222.SECRETBBBBBB"
	for _, ut := range []string{userATok, userBTok} {
		sess, cerr := mcp.NewClient(&mcp.Implementation{Name: "u", Version: "1"}, nil).Connect(
			ctx, &mcp.StreamableClientTransport{
				Endpoint:   passHTTP.URL,
				HTTPClient: bearerHTTPClient(ut),
			}, nil,
		)
		if cerr != nil {
			t.Fatalf("passthrough connect: %v", cerr)
		}
		if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "buckets"}); err != nil {
			t.Fatalf("passthrough CallTool: %v", err)
		}
		_ = sess.Close()
	}

	mu.Lock()
	gotAuth := append([]string(nil), seenUpstreamAuth...)
	seenUpstreamAuth = nil
	mu.Unlock()
	if len(gotAuth) != 2 || gotAuth[0] != "Bearer "+userATok || gotAuth[1] != "Bearer "+userBTok {
		t.Fatalf("passthrough upstream Authorization headers = %v, want caller tokens", gotAuth)
	}

	// Part B: SEP-990 RFC 8693 Token Exchange swaps caller HS256 JWT for upstream Dynatrace token!
	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":      "dt0s16.EXCHANGED_UPSTREAM_TOKEN",
			"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
			"token_type":        "Bearer",
			"expires_in":        300,
		})
	}))
	defer stsSrv.Close()

	hsSecret := "super-secret-enterprise-hmac-key-32b"
	exCfg := &config.Config{
		BaseURL:                   upstreamDT.URL,
		JWTHS256Secret:            hsSecret,
		TokenExchangeURL:          stsSrv.URL + "/token",
		TokenExchangeClientID:     "mcp-gateway",
		TokenExchangeClientSecret: "gateway-secret",
		TokenExchangeScopes:       []string{"storage:logs:read"},
	}
	exClient := client.NewClient(client.Config{BaseURL: upstreamDT.URL})
	exBundle, err := httpauth.Build(exCfg)
	if err != nil {
		t.Fatalf("httpauth.Build(exchange): %v", err)
	}
	exMCPSrv := mcp.NewServer(&mcp.Implementation{Name: "ex", Version: "4.0.0"}, nil)
	safety.AddTool(exMCPSrv, &mcp.Tool{
		Name:        "buckets",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		body, gerr := exClient.GET(ctx, "/ref/v1/time-zones", nil)
		if gerr != nil {
			return nil, nil, gerr
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(body)}}}, nil, nil
	})
	exHTTP := httptest.NewServer(exBundle.Middleware(
		mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return exMCPSrv }, nil),
	))
	defer exHTTP.Close()

	callerJWT := signHS256(t, hsSecret, map[string]any{
		"sub": "sre-engineer@corp.example",
		"exp": time.Now().Add(10 * time.Minute).Unix(),
	})
	exSess, err := mcp.NewClient(&mcp.Implementation{Name: "sre", Version: "1"}, nil).Connect(
		ctx, &mcp.StreamableClientTransport{
			Endpoint:   exHTTP.URL,
			HTTPClient: bearerHTTPClient(callerJWT),
		}, nil,
	)
	if err != nil {
		t.Fatalf("RFC 8693 session connect: %v", err)
	}
	defer exSess.Close()
	if _, err := exSess.CallTool(ctx, &mcp.CallToolParams{Name: "buckets"}); err != nil {
		t.Fatalf("RFC 8693 CallTool: %v", err)
	}

	mu.Lock()
	gotEx := append([]string(nil), seenUpstreamAuth...)
	mu.Unlock()
	if len(gotEx) != 1 || gotEx[0] != "Bearer dt0s16.EXCHANGED_UPSTREAM_TOKEN" {
		t.Fatalf("RFC 8693 upstream Authorization = %v, want exchanged token", gotEx)
	}
}

func TestJWKSColdStartAndTokenExchangeSingleflightStampedeProtection(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	var jwksHits, stsHits atomic.Int32
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks.json":
			jwksHits.Add(1)
			time.Sleep(25 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{ed25519JWK("ed-stampede", edPub)},
			})
		case "/sts":
			stsHits.Add(1)
			time.Sleep(25 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      "dt0s16.SINGLEFLIGHT_EXCHANGED",
				"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
				"token_type":        "Bearer",
				"expires_in":        300,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpSrv.Close()

	cfg := &config.Config{
		BaseURL:                   "https://example.apps.dynatrace.com",
		OIDCIssuerURL:             idpSrv.URL,
		OIDCJWKSURL:               idpSrv.URL + "/jwks.json",
		TokenExchangeURL:          idpSrv.URL + "/sts",
		TokenExchangeClientID:     "gw",
		TokenExchangeClientSecret: "gw-secret",
	}
	bundle, err := httpauth.Build(cfg)
	if err != nil {
		t.Fatalf("httpauth.Build: %v", err)
	}

	protected := bundle.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok := client.UserBearerTokenFromContext(r.Context()); tok != "dt0s16.SINGLEFLIGHT_EXCHANGED" {
			http.Error(w, "missing exchanged token", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv := httptest.NewServer(protected)
	defer srv.Close()

	jwtTok := signEdDSA(t, edPriv, "ed-stampede", map[string]any{
		"iss": idpSrv.URL,
		"sub": "sre-burst@corp.example",
		"exp": time.Now().Add(10 * time.Minute).Unix(),
	})

	const concurrency = 24
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for range concurrency {
		wg.Go(func() {
			if postWithBearer(t, srv.URL+"/mcp", jwtTok, "", `{}`) == http.StatusOK {
				okCount.Add(1)
			}
		})
	}
	wg.Wait()

	if got := okCount.Load(); got != concurrency {
		t.Fatalf("HTTP 200 responses = %d, want %d", got, concurrency)
	}
	if got := jwksHits.Load(); got != 1 {
		t.Fatalf("cold-start JWKS HTTP fetches = %d, want 1 (singleflight coalesced)", got)
	}
	if got := stsHits.Load(); got != 1 {
		t.Fatalf("RFC 8693 STS HTTP exchanges = %d, want 1 (singleflight coalesced)", got)
	}
}

// ==================== Test Cryptographic Helpers ====================

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecP256JWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"kid": kid,
		"x":   base64.RawURLEncoding.EncodeToString(padBytes(pub.X.Bytes(), 32)),
		"y":   base64.RawURLEncoding.EncodeToString(padBytes(pub.Y.Bytes(), 32)),
	}
}

func ed25519JWK(kid string, pub ed25519.PublicKey) map[string]any {
	return map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"kid": kid,
		"x":   base64.RawURLEncoding.EncodeToString(pub),
	}
}

func padBytes(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

func signRS256(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	in := jwtSigningInput(t, map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"}, claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signES256(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	in := jwtSigningInput(t, map[string]any{"alg": "ES256", "kid": kid, "typ": "JWT"}, claims)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	rawSig := append(padBytes(r.Bytes(), 32), padBytes(s.Bytes(), 32)...)
	return in + "." + base64.RawURLEncoding.EncodeToString(rawSig)
}

func signEdDSA(t *testing.T, priv ed25519.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	in := jwtSigningInput(t, map[string]any{"alg": "EdDSA", "kid": kid, "typ": "JWT"}, claims)
	sig := ed25519.Sign(priv, []byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signHS256(t *testing.T, secret string, claims map[string]any) string {
	t.Helper()
	in := jwtSigningInput(t, map[string]any{"alg": "HS256", "typ": "JWT"}, claims)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func jwtSigningInput(t *testing.T, hdr, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
}

type bearerRoundTripper struct {
	token string
	base  http.RoundTripper
}

func (rt *bearerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+rt.token)
	return rt.base.RoundTrip(clone)
}

func bearerHTTPClient(token string) *http.Client {
	return &http.Client{
		Transport: &bearerRoundTripper{token: token, base: http.DefaultTransport},
	}
}

func postWithBearer(t *testing.T, url, token, sessionID, body string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}
