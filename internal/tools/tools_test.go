package tools_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/client"
	"dynatrace-account-mcp/internal/config"
	"dynatrace-account-mcp/internal/toolname"
	"dynatrace-account-mcp/internal/toolsets"
)

func newAccountSession(t *testing.T, apiHandler http.HandlerFunc) *mcp.ClientSession {
	t.Helper()

	ssoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"test-oauth-jwt","expires_in":300}`))
	}))
	t.Cleanup(ssoSrv.Close)

	apiSrv := httptest.NewServer(apiHandler)
	t.Cleanup(apiSrv.Close)

	toolname.Init("dt_ac_")
	t.Cleanup(func() { toolname.Init("dt_ac_") })

	cfg := &config.Config{
		AccountUUID:  "acc-9999",
		ClientID:     "dt0s02.TEST",
		ClientSecret: "dt0s02.TEST.SECRET",
	}
	dtClient := client.NewClient(client.Config{
		BaseURL:      apiSrv.URL,
		SSOTokenURL:  ssoSrv.URL,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		AccountUUID:  cfg.AccountUUID,
	})

	s := mcp.NewServer(&mcp.Implementation{Name: "test-account-mcp", Version: "test"}, nil)
	toolsets.RegisterAll(s, dtClient, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func callAcTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s): %v", name, err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String(), res.IsError
}

func TestAll11AccountManagementToolsetsDispatchAndReadOnly(t *testing.T) {
	seenPaths := make(map[string]bool)
	cs := newAccountSession(t, func(w http.ResponseWriter, r *http.Request) {
		seenPaths[r.URL.Path] = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[],"data":[],"subscriptions":[],"users":[],"groups":[],"policies":[],"policyBindings":[],"content":[]}`))
	})

	listRes, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(listRes.Tools) != 85 {
		t.Fatalf("registered tools = %d, want 85", len(listRes.Tools))
	}
	if probs := toolname.Problems(); len(probs) > 0 {
		t.Fatalf("toolname.Problems: %v", probs)
	}

	// Invoke at least one representative tool across all 11 Account Management domain toolsets + whoami:
	calls := []struct {
		tool string
		args map[string]any
		path string
	}{
		{"dt_ac_whoami", map[string]any{"verify": true}, "/iam/v1/accounts/acc-9999/limits"},
		{"dt_ac_environments_list", nil, "/env/v2/accounts/acc-9999/environments"},
		{"dt_ac_subscriptions_list", nil, "/sub/v2/accounts/acc-9999/subscriptions"},
		{"dt_ac_subscription_forecast", nil, "/sub/v2/accounts/acc-9999/subscriptions/forecast"},
		{"dt_ac_limits_get", nil, "/iam/v1/accounts/acc-9999/limits"},
		{"dt_ac_audit_logs_list", nil, "/audit/v1/accounts/acc-9999"},
		{"dt_ac_users_list", nil, "/iam/v1/accounts/acc-9999/users"},
		{"dt_ac_groups_list", nil, "/iam/v1/accounts/acc-9999/groups"},
		{"dt_ac_policies_list", map[string]any{"level_type": "account"}, "/iam/v1/repo/account/acc-9999/policies"},
		{"dt_ac_policy_bindings_list", map[string]any{"level_type": "account"}, "/iam/v1/repo/account/acc-9999/bindings"},
		{"dt_ac_policy_boundaries_list", nil, "/iam/v1/repo/account/acc-9999/boundaries"},
		{"dt_ac_service_users_list", nil, "/iam/v1/accounts/acc-9999/service-users"},
		{"dt_ac_platform_tokens_list", nil, "/iam/v1/accounts/acc-9999/platform-tokens"},
		{"dt_ac_costcenters_list", nil, "/v1/accounts/acc-9999/settings/costcenters"},
	}

	for _, tc := range calls {
		out, isErr := callAcTool(t, cs, tc.tool, tc.args)
		if isErr {
			t.Fatalf("%s returned error: %s", tc.tool, out)
		}
		if !seenPaths[tc.path] {
			t.Errorf("%s did not hit expected path %s (seen: %v)", tc.tool, tc.path, seenPaths)
		}
	}

	// Verify resolveLevel rejects invalid level_type cleanly before making an HTTP request
	badLvlOut, isErr := callAcTool(t, cs, "dt_ac_policies_list", map[string]any{"level_type": "bogus"})
	if !isErr || !strings.Contains(badLvlOut, "not valid") {
		t.Fatalf("expected invalid level_type error, got isErr=%v out=%s", isErr, badLvlOut)
	}

	// Verify DT_READ_ONLY=true filters out mutating tools
	t.Setenv("DT_READ_ONLY", "true")
	roCS := newAccountSession(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	})
	roTools, err := roCS.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("RO ListTools: %v", err)
	}
	for _, tl := range roTools.Tools {
		if tl.Annotations == nil || !tl.Annotations.ReadOnlyHint {
			t.Errorf("DT_READ_ONLY=true leaked mutating tool %s", tl.Name)
		}
	}
	whoamiOut, isErr := callAcTool(t, roCS, "dt_ac_whoami", nil)
	if isErr {
		t.Fatalf("RO whoami error: %s", whoamiOut)
	}
	var parsed map[string]any
	_ = json.Unmarshal([]byte(whoamiOut), &parsed)
	if parsed["readOnly"] != true || parsed["accountUuid"] != "acc-9999" {
		t.Fatalf("unexpected whoami output: %s", whoamiOut)
	}
}
