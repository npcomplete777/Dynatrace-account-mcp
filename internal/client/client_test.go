package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAccountClientOAuthCaching401RefreshAndSafetyGuards(t *testing.T) {
	var tokenCalls atomic.Int32
	var apiCalls atomic.Int32

	ssoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := tokenCalls.Add(1)
		_ = r.ParseForm()
		if r.FormValue("grant_type") != "client_credentials" || r.FormValue("resource") != "urn:dtaccount:acc-1111" {
			t.Errorf("unexpected OAuth form: %v", r.Form)
		}
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = w.Write([]byte(`{"access_token":"tok-initial","expires_in":300}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok-refreshed","expires_in":300}`))
	}))
	defer ssoSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callNum := apiCalls.Add(1)
		auth := r.Header.Get("Authorization")
		if r.URL.Path == "/iam/v1/accounts/acc-1111/force-401" && auth == "Bearer tok-initial" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":401,"message":"expired"}}`))
			return
		}
		_ = callNum
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer apiSrv.Close()

	c := NewClient(Config{
		BaseURL:      apiSrv.URL,
		SSOTokenURL:  ssoSrv.URL,
		ClientID:     "dt0s02.CLIENT",
		ClientSecret: "dt0s02.CLIENT.SECRET",
		AccountUUID:  "acc-1111",
	})

	// 1. Initial GET acquires OAuth token and caches it for subsequent calls
	if _, err := c.GET(context.Background(), "/env/v2/accounts/acc-1111/environments", url.Values{}); err != nil {
		t.Fatalf("first GET: %v", err)
	}
	if _, err := c.GET(context.Background(), "/env/v2/accounts/acc-1111/environments", url.Values{}); err != nil {
		t.Fatalf("second GET: %v", err)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("tokenCalls = %d, want 1 (cached)", tokenCalls.Load())
	}

	// 2. HTTP 401 triggers transparent one-shot OAuth token refresh
	if _, err := c.GET(context.Background(), "/iam/v1/accounts/acc-1111/force-401", url.Values{}); err != nil {
		t.Fatalf("401 refresh GET failed: %v", err)
	}
	if tokenCalls.Load() != 2 {
		t.Fatalf("expected OAuth refresh on 401, tokenCalls = %d, want 2", tokenCalls.Load())
	}

	// 3. Per-caller Bearer token passthrough skips client_credentials
	passCtx := WithUserBearerToken(context.Background(), "caller-jwt-token")
	if _, err := c.GET(passCtx, "/ref/v1/time-zones", nil); err != nil {
		t.Fatalf("passthrough GET: %v", err)
	}
	if tokenCalls.Load() != 2 {
		t.Fatalf("passthrough should not call SSO endpoint, tokenCalls = %d", tokenCalls.Load())
	}

	// 4. Email path redaction & safe path guardrails
	if got := redactPath("/iam/v1/accounts/acc-1111/users/alice%40example.com"); !strings.HasSuffix(got, "/{email}") {
		t.Errorf("redactPath failed to mask encoded email: %q", got)
	}
	if err := checkSafePath("/iam/v1/../secrets"); err == nil {
		t.Error("expected path traversal rejection")
	}

	// 5. DT_READ_ONLY=true blocks mutating methods
	t.Setenv("DT_READ_ONLY", "true")
	if _, err := c.DELETE(context.Background(), "/iam/v1/accounts/acc-1111/groups/g1", nil); err == nil {
		t.Fatal("expected DT_READ_ONLY=true to block DELETE")
	}
}
