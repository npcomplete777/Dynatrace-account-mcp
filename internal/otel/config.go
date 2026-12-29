package otel

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

type exportMode struct {
	enabled        bool
	name           string
	host           string
	base           string
	headers        map[string]string
	traces         bool
	metrics        bool
	logs           bool
	runtimeMetrics bool
	propagate      bool
	note           string
}

var endpointEnvVars = []string{
	"OTEL_EXPORTER_OTLP_ENDPOINT",
	"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
	"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
	"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
}

var tenantEnvVars = []string{"DT_OTLP_TENANT_URL", "DT_TENANT_URL"}
var tokenEnvVars = []string{"DT_OTLP_API_TOKEN", "DT_API_TOKEN"}

// managementTokenEnvVars hold tokens that drive the tenant being managed or
// authenticate incoming MCP requests. Using one of those as the telemetry
// ingest token ships a broadly scoped credential to an OTLP destination.
var managementTokenEnvVars = []string{
	"DYNATRACE_API_TOKEN",
	"DT_PLATFORM_TOKEN",
	"DYNATRACE_PLATFORM_TOKEN",
	"MCP_HTTP_BEARER_TOKEN",
	"DT_OAUTH_CLIENT_SECRET",
}

func resolveMode() (exportMode, error) {
	m := exportMode{}
	m.traces, m.metrics, m.logs = signalsFromEnv()
	m.runtimeMetrics = envBoolDefault("DT_OTEL_RUNTIME_METRICS", true)
	m.propagate = envBoolDefault("DT_OTEL_PROPAGATE", false)

	if envBoolDefault("OTEL_SDK_DISABLED", false) {
		m.note = "OTEL_SDK_DISABLED is set"
		return m, nil
	}

	// Honor standard per-signal OTEL_<SIGNAL>_EXPORTER variables ("otlp" / "none").
	tracesExplicit, tracesOTLP := exporterSignalSetting("OTEL_TRACES_EXPORTER")
	metricsExplicit, metricsOTLP := exporterSignalSetting("OTEL_METRICS_EXPORTER")
	logsExplicit, logsOTLP := exporterSignalSetting("OTEL_LOGS_EXPORTER")
	if tracesExplicit {
		m.traces = m.traces && tracesOTLP
	}
	if metricsExplicit {
		m.metrics = m.metrics && metricsOTLP
	}
	if logsExplicit {
		m.logs = m.logs && logsOTLP
	}

	for _, name := range endpointEnvVars {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			if !m.traces && !m.metrics && !m.logs {
				m.note = "all signals disabled via OTEL_*_EXPORTER"
				return m, nil
			}
			m.enabled = true
			m.name = "standard"
			m.host = hostOf(v)
			return m, nil
		}
	}
	if (tracesExplicit && m.traces) || (metricsExplicit && m.metrics) || (logsExplicit && m.logs) {
		m.enabled = true
		m.name = "standard"
		m.host = "localhost:4318"
		return m, nil
	}

	tenant := firstEnv(tenantEnvVars...)
	token := firstEnv(tokenEnvVars...)
	if tenant == "" || token == "" {
		if tenant != "" || token != "" {
			m.note = "set both " + tenantEnvVars[0] + " and " + tokenEnvVars[0] + " to export to a tenant"
		}
		return m, nil
	}

	for _, name := range managementTokenEnvVars {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" && v == token {
			m.note = "the telemetry token equals " + name
			return m, fmt.Errorf("refusing to enable telemetry: the telemetry token is the same value as %s, "+
				"which is not a dedicated OTLP ingest token; issue a separate token with only "+
				"openTelemetryTrace.ingest, metrics.ingest and logs.ingest", name)
		}
	}

	base, err := dynatraceOTLPBase(tenant)
	if err != nil {
		m.note = "tenant URL is unusable"
		return m, err
	}
	m.enabled = true
	m.name = "dynatrace"
	m.base = base
	m.host = hostOf(base)
	m.headers = map[string]string{"Authorization": "Api-Token " + token}
	return m, nil
}

func dynatraceOTLPBase(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("tenant URL is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil {
		return "", fmt.Errorf("tenant URL is not a URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("tenant URL scheme %q is not http(s)", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("tenant URL has no host")
	}
	u.Host = strings.Replace(u.Host, ".apps.dynatrace.com", ".live.dynatrace.com", 1)
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	p := strings.TrimRight(u.Path, "/")
	p = strings.TrimSuffix(p, "/api/v2/otlp")
	p = strings.TrimSuffix(p, "/api/v2")
	u.Path = p + "/api/v2/otlp"
	return u.String(), nil
}

func exporterSignalSetting(envVar string) (explicit bool, wantOTLP bool) {
	raw := strings.TrimSpace(os.Getenv(envVar))
	if raw == "" {
		return false, false
	}
	for entry := range strings.SplitSeq(raw, ",") {
		if strings.EqualFold(strings.TrimSpace(entry), "otlp") {
			return true, true
		}
	}
	return true, false
}

func signalsFromEnv() (traces, metrics, logs bool) {
	v := strings.TrimSpace(os.Getenv("DT_OTEL_SIGNALS"))
	if v == "" {
		return true, true, true
	}
	for part := range strings.SplitSeq(v, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "traces", "trace":
			traces = true
		case "metrics", "metric":
			metrics = true
		case "logs", "log":
			logs = true
		}
	}
	return traces, metrics, logs
}

func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "unknown"
	}
	return u.Host
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

func envOr(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func envBoolDefault(name string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	}
	return fallback
}

func anyTelemetryEnv() bool {
	for _, n := range endpointEnvVars {
		if os.Getenv(n) != "" {
			return true
		}
	}
	for _, n := range append(append([]string{}, tenantEnvVars...), tokenEnvVars...) {
		if os.Getenv(n) != "" {
			return true
		}
	}
	for _, n := range []string{"OTEL_SDK_DISABLED", "DT_OTEL_SIGNALS", "DT_OTEL_DEBUG"} {
		if os.Getenv(n) != "" {
			return true
		}
	}
	return false
}

func logStartup(cfg Config, m exportMode, err error) {
	switch {
	case err != nil:
		Logger().Warn("otel: disabled", "reason", redactString(err.Error()), "server", cfg.ServerKind)
	case m.enabled:
		Logger().Info("otel: enabled",
			"mode", m.name,
			"endpoint_host", m.host,
			"signals", signalList(m),
			"server", cfg.ServerKind,
			"transport", cfg.Transport,
		)
	case m.note != "":
		Logger().Info("otel: disabled", "reason", m.note, "server", cfg.ServerKind)
	case anyTelemetryEnv():
		Logger().Info("otel: disabled", "reason", "no OTLP destination configured", "server", cfg.ServerKind)
	default:
	}
}

func signalList(m exportMode) string {
	var on []string
	if m.traces {
		on = append(on, "traces")
	}
	if m.metrics {
		on = append(on, "metrics")
	}
	if m.logs {
		on = append(on, "logs")
	}
	if len(on) == 0 {
		return "none"
	}
	return strings.Join(on, ",")
}
