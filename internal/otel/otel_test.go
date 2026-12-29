package otel

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedactString_AllDynatraceTokenFamilies(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"platform token dt0s16", "auth failed for dt0s16.ABCDEFGH.0123456789ABCDEF0123456789ABCDEF"},
		{"classic api token dt0c01", "using dt0c01.ABCD1234.0123456789ABCDEF0123456789ABCDEF"},
		{"oauth token dt0s02", "token dt0s02.ABCD1234.0123456789ABCDEF0123456789ABCDEF"},
		{"truncated platform token", "partial dt0s16.ABCDEFGHIJKL"},
		{"bearer header", "Authorization: Bearer super-secret-http-token-12345"},
		{"api-token header", "Authorization: Api-Token dt0c01.ABCD1234.EFGH56789012"},
		{"jwt token", "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"},
		{"oauth client_secret", "https://sso.dynatrace.com/token?client_secret=mysecretvalue123&grant_type=client_credentials"},
		{"feature management sdk key", "key dt01.server_us_AbCdEf123456.0123456789abcdef0123456789abcdef_secret"},
		{"proxy-authorization header", "Proxy-Authorization: Basic dXNlcjpzdXBlcnNlY3JldA=="},
		{"json secret field", `{"clientSecret":"top-secret-val","apiKey":"k-12345"}`},
		{"json secret array", `{"clientSecrets":["arr-secret-1","arr-secret-2"],"name":"keep-me"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if got == tc.in {
				t.Fatalf("Redact(%q) left secret untouched", tc.in)
			}
			if !strings.Contains(got, "[redacted]") {
				t.Errorf("Redact(%q) = %q, expected [redacted] marker", tc.in, got)
			}
			for _, leak := range []string{
				"0123456789ABCDEF", "mysecretvalue123", "super-secret-http-token",
				"0123456789abcdef0123456789abcdef_secret", "dXNlcjpzdXBlcnNlY3JldA==",
				"top-secret-val", "arr-secret-1", "arr-secret-2",
			} {
				if strings.Contains(got, leak) {
					t.Errorf("Redact(%q) leaked secret %q: %q", tc.in, leak, got)
				}
			}
		})
	}

	// Non-secret polling/pagination tokens and token metadata names must stay intact.
	preserved := `{"requestToken":"req-poll-123","pageToken":"pg-9","evaluationToken":"ev-1","tokenName":"ci-bot"}`
	if got := Redact(preserved); got != preserved {
		t.Errorf("Redact altered non-secret polling/pagination tokens: got %s, want %s", got, preserved)
	}
}

func TestTruncate_PreservesValidUTF8AndByteBound(t *testing.T) {
	// "€" is 3 bytes; 200 copies = 600 bytes (> maxAttrValueLen = 250).
	in := strings.Repeat("€", 200)
	got := truncate(in)
	if !utf8.ValidString(got) {
		t.Fatalf("truncate produced invalid UTF-8: %q", got)
	}
	if len(got) > maxAttrValueLen {
		t.Errorf("len(truncate) = %d, exceeds maxAttrValueLen %d", len(got), maxAttrValueLen)
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("expected ellipsis suffix, got %q", got)
	}
}

func TestTemplate_BoundedAndValidUTF8(t *testing.T) {
	cases := []struct {
		path       string
		wantTmpl   string
		wantFamily string
	}{
		{
			"/platform/document/v1/documents/2f1c3a4b-1111-2222-3333-444455556666/content?foo=bar",
			"/platform/document/v1/documents/{id}/content",
			"document",
		},
		{
			"/platform/slo/v1/slos/my-custom-slo-id",
			"/platform/slo/v1/slos/{id}",
			"slo",
		},
		{
			"/platform/slo/v1/slos/evaluation:poll?evaluation-token=secret",
			"/platform/slo/v1/slos/evaluation:poll",
			"slo",
		},
		{
			"/platform/settings/v1/objects/vu9U3hXa3q0AAAABABlidWlsdGluOm9wZW5waXBlbGluZQ",
			"/platform/settings/v1/objects/{id}",
			"settings",
		},
		{
			"/platform/app-engine/edge-connect/v1/edge-connects/11111111-2222-3333-4444-555555555555",
			"/platform/app-engine/edge-connect/v1/edge-connects/{id}",
			"app-engine.edge-connect",
		},
		{
			"/platform/management/v1/effective-permissions:resolve",
			"/platform/management/v1/effective-permissions:resolve",
			"management",
		},
		{
			"/platform/extensions/v2/extensions/com.dynatrace.extension.postgres/monitoring-configurations",
			"/platform/extensions/v2/extensions/{id}/monitoring-configurations",
			"extensions",
		},
		{
			"/platform/classic/environment-api/v2/entities/SERVICE-1234567890ABCDEF",
			"/platform/classic/environment-api/v2/entities/{entityId}",
			"classic.entities",
		},
		{
			"/platform/app-engine/registry/v1/apps/my.app/releases/1.4.2-rc.1",
			"/platform/app-engine/registry/v1/apps/{id}/releases/{version}",
			"app-engine.registry",
		},
		{
			"/platform/feature-management/v0.1/projects/checkout/features/new-cart/release-stage-targeting/prod",
			"/platform/feature-management/v0.1/projects/{id}/features/{id}/release-stage-targeting/{id}",
			"feature-management",
		},
		{
			"/platform-reserved/codelevelanalysis/v0.1/methodhotspots/PROCESS_GROUP_INSTANCE-1234567890ABCDEF",
			"/platform-reserved/codelevelanalysis/v0.1/methodhotspots/{entityId}",
			"codelevelanalysis",
		},
		{
			"/platform/iam/v1/organizational-levels/environment/nxy41179/groups",
			"/platform/iam/v1/organizational-levels/environment/{id}/groups",
			"iam",
		},
		{
			"/iam/v1/repo/account/my-acct-99/bindings/pol-short/grp-short",
			"/iam/v1/repo/account/{id}/bindings/{id}/{id}",
			"iam",
		},
		{
			"/platform/storage/resource-store/v1/files/tabular/lookup:upload",
			"/platform/storage/resource-store/v1/files/tabular/lookup:upload",
			"storage",
		},
		{
			"/platform/app-engine/registry/v1/actions/dynatrace.slack/slack-send-message",
			"/platform/app-engine/registry/v1/actions/{id}/{id}",
			"app-engine.registry",
		},
		{
			"/platform/app-engine/app-functions/v1/apps/dynatrace.slack/api/v1/channels/send",
			"/platform/app-engine/app-functions/v1/apps/{id}/api/{function}",
			"app-engine.app-functions",
		},
		{
			"/platform/state-management/v1/dynatrace.notebooks/user-app-states",
			"/platform/state-management/v1/{id}/user-app-states",
			"state-management",
		},
		{
			"/platform/notification/v2/resource-notifications/WORKFLOW/wf-short",
			"/platform/notification/v2/resource-notifications/{id}/{id}",
			"notification",
		},
		{
			"/api/config/v1/service/customServices/java/rule-123/validator",
			"/api/config/v1/service/customServices/java/{id}/validator",
			"config.service",
		},
		{
			"/api/config/v1/symfiles/MOBILE_APPLICATION-1234567890ABCDEF/ANDROID/com.example.app/1.2.3/symbols.zip",
			"/api/config/v1/symfiles/{entityId}/{id}/{id}/{version}/{id}",
			"config.symfiles",
		},
	}
	for _, tc := range cases {
		tmpl, fam := Template("GET", tc.path)
		if tmpl != tc.wantTmpl || fam != tc.wantFamily {
			t.Errorf("Template(%q) = (%q, %q), want (%q, %q)", tc.path, tmpl, fam, tc.wantTmpl, tc.wantFamily)
		}
	}

	// Pathological multi-byte path exceeding maxTemplateLen must remain valid UTF-8.
	longUTF8 := "/platform/storage/" + strings.Repeat("日本語/", 40)
	tmpl, _ := Template("GET", longUTF8)
	if !utf8.ValidString(tmpl) {
		t.Errorf("Template produced invalid UTF-8 on long multi-byte path: %q", tmpl)
	}
	if len(tmpl) > maxTemplateLen {
		t.Errorf("len(tmpl) = %d, want <= %d", len(tmpl), maxTemplateLen)
	}
}

func TestResolveMode_RefusesManagementAndBearerTokens(t *testing.T) {
	for _, envVar := range []string{"DT_PLATFORM_TOKEN", "DYNATRACE_PLATFORM_TOKEN", "MCP_HTTP_BEARER_TOKEN"} {
		t.Run(envVar, func(t *testing.T) {
			t.Setenv("OTEL_SDK_DISABLED", "")
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
			t.Setenv("DT_OTLP_TENANT_URL", "https://abc12345.apps.dynatrace.com")
			t.Setenv("DT_OTLP_API_TOKEN", "shared-token-value")
			t.Setenv(envVar, "shared-token-value")

			_, err := resolveMode()
			if err == nil {
				t.Fatalf("expected resolveMode to refuse %s reuse as OTLP token", envVar)
			}
		})
	}
}

func TestLogger_RedactsPlatformTokenAndSupportsJSONFormat(t *testing.T) {
	var buf bytes.Buffer
	t.Setenv("DT_LOG_FORMAT", "json")
	setLogWriter(&buf)
	t.Cleanup(func() {
		t.Setenv("DT_LOG_FORMAT", "")
		setLogWriter(nil)
	})

	Logger().Info("failed request", "auth", "Bearer dt0s16.PUBLICID.SUPERSECRET1234567890")
	out := buf.String()
	if strings.Contains(out, "SUPERSECRET1234567890") {
		t.Fatalf("logger leaked dt0s16 secret: %s", out)
	}
	if !strings.Contains(out, `"msg":"failed request"`) {
		t.Errorf("expected JSON log format when DT_LOG_FORMAT=json, got: %s", out)
	}
}

func TestInitNoopWhenUnconfigured(t *testing.T) {
	for _, k := range endpointEnvVars {
		t.Setenv(k, "")
	}
	t.Setenv("DT_OTLP_TENANT_URL", "")
	t.Setenv("DT_TENANT_URL", "")
	t.Setenv("DT_OTLP_API_TOKEN", "")
	t.Setenv("DT_API_TOKEN", "")

	var buf bytes.Buffer
	shutdown, err := Init(context.Background(), Config{
		ServiceName: "dynatrace-account-mcp",
		ServerKind:  "account",
		Transport:   "stdio",
		Stderr:      &buf,
	})
	if err != nil {
		t.Fatalf("Init unexpected error: %v", err)
	}
	defer shutdown(context.Background())
	if Enabled() {
		t.Error("Enabled() must be false when no OTLP destination is configured")
	}
	if buf.Len() != 0 {
		t.Errorf("unconfigured Init must stay silent on stderr, got %q", buf.String())
	}
}

func BenchmarkTemplate(b *testing.B) {
	paths := []string{
		"/platform/storage/query/v1/query:execute",
		"/platform/document/v1/documents/2f1c3a4b-1111-2222-3333-444455556666/content?foo=bar",
		"/platform/classic/environment-api/v2/entities/SERVICE-1234567890ABCDEF",
		"/platform/app-engine/registry/v1/apps/my.app/releases/1.4.2-rc.1",
	}
	b.ReportAllocs()
	for b.Loop() {
		for _, p := range paths {
			_, _ = Template("GET", p)
		}
	}
}
