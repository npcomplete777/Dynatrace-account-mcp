package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_NoConfigFile(t *testing.T) {
	noConfigFile(t)
	clearAccountEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ClientID != "" {
		t.Errorf("expected empty ClientID, got %q", cfg.ClientID)
	}
	// with no file, every tool stays enabled
	if !cfg.IsEnabled("anything") {
		t.Error("expected unknown tool to be enabled by default")
	}
}

func TestLoad_ClientIDFromEnv(t *testing.T) {
	noConfigFile(t)
	clearAccountEnv(t)
	t.Setenv("DT_OAUTH_CLIENT_ID", "dt0s02.CLIENT")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ClientID != "dt0s02.CLIENT" {
		t.Errorf("expected ClientID %q, got %q", "dt0s02.CLIENT", cfg.ClientID)
	}
}

// The filter algorithm itself is covered by dtconfig; this pins that Load
// actually wires the file's rules into this server's Config.
func TestLoad_WithConfigFile(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	content := []byte("tools:\n  some_tool:\n    enabled: false\n")
	if err := os.WriteFile(cfgPath, content, 0644); err != nil {
		t.Fatal(err)
	}
	clearAccountEnv(t)
	t.Setenv("DYNATRACE_CONFIG_FILE", cfgPath)
	t.Setenv("DT_OAUTH_CLIENT_ID", "token")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.IsEnabled("some_tool") {
		t.Error("expected some_tool to be disabled")
	}
}

func TestLoad_ExplicitMissingFileIsAnError(t *testing.T) {
	t.Setenv("DYNATRACE_CONFIG_FILE", filepath.Join(t.TempDir(), "nonexistent.yaml"))
	if _, err := Load(); err == nil {
		t.Fatal("an explicitly configured config file that does not exist must be an error; " +
			"starting anyway silently drops an allowlist and registers every tool")
	}
}

// A Config built by hand (tests, and any future caller that does not load a
// file) carries no filter at all, which must still enable every tool.
func TestIsEnabled_NoFilterEnablesEverything(t *testing.T) {
	if !(&Config{}).IsEnabled("dt_ac_users_list") {
		t.Error("a Config with no tool filter must enable every tool")
	}
}

func TestIsEnabled_UsesTheFilter(t *testing.T) {
	off := false
	cfg := &Config{filter: &ToolFilter{
		Tools: map[string]ToolConfig{"disabled_tool": {Enabled: &off}},
	}}
	if cfg.IsEnabled("disabled_tool") {
		t.Error("expected disabled_tool to be disabled")
	}
	if !cfg.IsEnabled("other_tool") {
		t.Error("expected an unlisted tool to stay enabled")
	}
}

func TestValidate_ClientCredsMustPair(t *testing.T) {
	cfg := &Config{ClientID: "dt0s02.CLIENT"}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error when only ClientID is set")
	}
	cfg.ClientSecret = "secret"
	if err := cfg.Validate(); err != nil {
		t.Errorf("unexpected error with paired creds: %v", err)
	}
}

func TestValidate_NoCredsIsAllowed(t *testing.T) {
	// credentials are checked lazily at first API call, not at startup
	cfg := &Config{}
	if err := cfg.Validate(); err != nil {
		t.Errorf("unexpected error with no creds: %v", err)
	}
}

func TestValidate_BaseURLNotHTTPS(t *testing.T) {
	cfg := &Config{BaseURL: "http://example.com"}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for non-https BaseURL")
	}
	if !strings.Contains(err.Error(), "DT_ACCOUNT_BASE_URL") {
		t.Errorf("error does not name the variable to edit: %v", err)
	}
}

func TestValidate_BaseURLTrailingSlashIsTrimmed(t *testing.T) {
	cfg := &Config{BaseURL: "https://api.dynatrace.com/"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.BaseURL != "https://api.dynatrace.com" {
		t.Errorf("BaseURL = %q, want the trailing slash trimmed", cfg.BaseURL)
	}
}

func TestValidate_SSOURLNotHTTPS(t *testing.T) {
	cfg := &Config{SSOTokenURL: "http://sso.example.com/token"}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for non-https SSO URL")
	}
}

// The SSO token endpoint is a full URL whose path matters, and this check has
// never trimmed a trailing slash from it.
func TestValidate_SSOURLKeepsItsTrailingSlash(t *testing.T) {
	cfg := &Config{SSOTokenURL: "https://sso.dynatrace.com/sso/oauth2/token/"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.SSOTokenURL != "https://sso.dynatrace.com/sso/oauth2/token/" {
		t.Errorf("SSOTokenURL = %q, want it left untouched", cfg.SSOTokenURL)
	}
}

// noConfigFile makes Load() take the "no config file anywhere" path: no
// explicit DYNATRACE_CONFIG_FILE, and a working directory that holds no
// config.yaml. Pointing DYNATRACE_CONFIG_FILE at a missing file is no longer
// equivalent — an explicit path that cannot be read is an error.
func noConfigFile(t *testing.T) {
	t.Helper()
	t.Setenv("DYNATRACE_CONFIG_FILE", "")
	t.Chdir(t.TempDir())
}

func TestLoad_BearerTokenFromEnv(t *testing.T) {
	noConfigFile(t)
	t.Setenv("MCP_HTTP_BEARER_TOKEN", "s3cret")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.HTTPBearerToken != "s3cret" {
		t.Errorf("HTTPBearerToken = %q, want %q", cfg.HTTPBearerToken, "s3cret")
	}
}

func TestLoad_DebugAcceptsTruthyValues(t *testing.T) {
	for _, v := range []string{"true", "TRUE", "1", "yes", "on"} {
		t.Run(v, func(t *testing.T) {
			noConfigFile(t)
			t.Setenv("DT_DEBUG", "")
			t.Setenv("DYNATRACE_DEBUG", v)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !cfg.Debug {
				t.Errorf("DYNATRACE_DEBUG=%q should enable Debug", v)
			}
		})
	}
	t.Run("off", func(t *testing.T) {
		noConfigFile(t)
		t.Setenv("DT_DEBUG", "")
		t.Setenv("DYNATRACE_DEBUG", "no")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Debug {
			t.Error("DYNATRACE_DEBUG=no should not enable Debug")
		}
	})
}

// clearAccountEnv isolates a test from the developer's shell. These are the
// variables this server actually reads.
func clearAccountEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"DT_ACCOUNT_BASE_URL", "DT_SSO_TOKEN_URL", "DT_OAUTH_CLIENT_ID",
		"DT_OAUTH_CLIENT_SECRET", "DT_OAUTH_SCOPES", "DT_ACCOUNT_UUID",
		"DT_ACCOUNT_URN", "MCP_HTTP_BEARER_TOKEN",
	} {
		t.Setenv(k, "")
	}
}

func TestAccountUUIDFromEnv(t *testing.T) {
	const uuid = "11111111-2222-3333-4444-555555555555"
	cases := []struct{ name, uuidVar, urnVar, want, wantSource string }{
		{"unset", "", "", "", "DT_ACCOUNT_UUID"},
		{"bare uuid", uuid, "", uuid, "DT_ACCOUNT_UUID"},
		{"urn form is stripped", "urn:dtaccount:" + uuid, "", uuid, "DT_ACCOUNT_UUID"},
		{"falls back to DT_ACCOUNT_URN", "", "urn:dtaccount:" + uuid, uuid, "DT_ACCOUNT_URN"},
		{"DT_ACCOUNT_UUID wins", uuid, "urn:dtaccount:99999999-9999-9999-9999-999999999999", uuid, "DT_ACCOUNT_UUID"},
		{"whitespace trimmed", "  " + uuid + "  ", "", uuid, "DT_ACCOUNT_UUID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DT_ACCOUNT_UUID", tc.uuidVar)
			t.Setenv("DT_ACCOUNT_URN", tc.urnVar)
			got, source := accountUUIDFromEnv()
			if got != tc.want {
				t.Errorf("accountUUIDFromEnv() = %q, want %q", got, tc.want)
			}
			if source != tc.wantSource {
				t.Errorf("accountUUIDFromEnv() source = %q, want %q", source, tc.wantSource)
			}
		})
	}
}

func TestValidate_AccountUUIDPlaceholder(t *testing.T) {
	// The shipped mcp.json examples carry these values; a config copied but
	// never filled in has to say so rather than read like a malformed UUID.
	for _, placeholder := range []string{"REPLACE_ME", "YOUR_ACCOUNT_UUID", "<account-uuid>"} {
		cfg := &Config{
			AccountUUID:    placeholder,
			accountUUIDVar: "DT_ACCOUNT_URN",
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatalf("%q: expected an error", placeholder)
		}
		msg := err.Error()
		for _, want := range []string{"DT_ACCOUNT_URN", "placeholder", placeholder, "8-4-4-4-12"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%q: error %q does not mention %q", placeholder, msg, want)
			}
		}
	}

	// A merely malformed value gets the shape message, not the placeholder one.
	cfg := &Config{AccountUUID: "abc-123"}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected an error for a malformed UUID")
	}
	if strings.Contains(err.Error(), "placeholder") {
		t.Errorf("malformed value misreported as a placeholder: %v", err)
	}
	if !strings.Contains(err.Error(), "DT_ACCOUNT_UUID") {
		t.Errorf("error does not name the variable to edit: %v", err)
	}
}

func TestLooksLikePlaceholder(t *testing.T) {
	for _, v := range []string{"REPLACE_ME", "your_client_id", "<secret>", "CHANGEME", "TODO"} {
		if !looksLikePlaceholder(v) {
			t.Errorf("%q should be treated as a placeholder", v)
		}
	}
	for _, v := range []string{"", "11111111-2222-3333-4444-555555555555", "dt0s02.ABC123.DEF456"} {
		if looksLikePlaceholder(v) {
			t.Errorf("%q should not be treated as a placeholder", v)
		}
	}
}

func TestValidate_AccountUUIDShape(t *testing.T) {
	cfg := &Config{AccountUUID: "not-a-uuid"}
	if err := cfg.Validate(); err == nil {
		t.Error("expected an error for an account UUID that is not a UUID")
	}
	cfg.AccountUUID = "11111111-2222-3333-4444-555555555555"
	if err := cfg.Validate(); err != nil {
		t.Errorf("unexpected error for a well-formed UUID: %v", err)
	}
	cfg.AccountUUID = ""
	if err := cfg.Validate(); err != nil {
		t.Errorf("an unset account UUID must stay allowed: %v", err)
	}
}
