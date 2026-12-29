// Package config handles connection settings, HTTP/Zero-Trust auth options,
// resilience settings, and YAML tool filtering for the Dynatrace Account MCP server.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxBodyBytes            int64 = 10 * 1024 * 1024
	DefaultEventStoreMaxBytes      int64 = 16 * 1024 * 1024
	DefaultShutdownGrace                 = 30 * time.Second
	DefaultCircuitBreakerThreshold       = 10
	DefaultCircuitBreakerCooldown        = 15 * time.Second
)

// Config holds all server configuration including connection details and per-tool settings.
type Config struct {
	BaseURL      string // Account Management API base (default https://api.dynatrace.com)
	SSOTokenURL  string // OAuth2 token endpoint (default https://sso.dynatrace.com/sso/oauth2/token)
	ClientID     string
	ClientSecret string
	AccountUUID  string
	Scopes       string // optional space-separated OAuth scopes; empty = all scopes granted to the client
	Debug        bool

	DynamicToolsets bool

	// HTTP transport & topology options.
	HTTPBearerToken    string
	HTTPStateless      bool
	HTTPJSONResponse   bool
	HTTPH2C            bool
	EventStoreMaxBytes int
	AllowedHosts       []string
	AllowedOrigins     []string
	MaxBodyBytes       int64
	ShutdownGrace      time.Duration

	// Outbound resilience & continuous Go runtime diagnostics.
	CircuitBreakerThreshold int
	CircuitBreakerCooldown  time.Duration
	RateLimitRPS            float64
	FlightRecorder          bool
	FlightRecorderDir       string

	// Zero-Trust OAuth 2.1 / OIDC / Passthrough / SEP-990 Token Exchange options.
	PassthroughBearer         bool
	PublicURL                 string
	ResourceMetadataURL       string
	OIDCIssuerURL             string
	OIDCJWKSURL               string
	OIDCAudience              string
	JWTHS256Secret            string
	RequiredScopes            []string
	TokenExchangeURL          string
	TokenExchangeClientID     string
	TokenExchangeClientSecret string
	TokenExchangeAudience     string
	TokenExchangeScopes       []string

	// accountUUIDVar records whether AccountUUID came from DT_ACCOUNT_UUID or
	// DT_ACCOUNT_URN, so an error names the variable that has to be edited.
	accountUUIDVar string
	filter         *ToolFilter
	seenMu         sync.Mutex
	seenTools      map[string]bool
}

func accountUUIDFromEnv() (uuid, source string) {
	for _, envVar := range []string{"DT_ACCOUNT_UUID", "DT_ACCOUNT_URN"} {
		if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
			return strings.TrimPrefix(v, "urn:dtaccount:"), envVar
		}
	}
	return "", "DT_ACCOUNT_UUID"
}

// Load reads configuration from environment variables and the YAML config file.
func Load() (*Config, error) {
	maxBody, err := parsePositiveInt64Env("MCP_MAX_BODY_BYTES", DefaultMaxBodyBytes)
	if err != nil {
		return nil, err
	}
	eventStoreBytes, err := parseNonNegativeInt64Env("MCP_EVENT_STORE_MAX_BYTES", DefaultEventStoreMaxBytes)
	if err != nil {
		return nil, err
	}
	graceSec, err := parsePositiveInt64Env("MCP_SHUTDOWN_GRACE_SECONDS", int64(DefaultShutdownGrace/time.Second))
	if err != nil {
		return nil, err
	}
	cbThreshold, err := parseNonNegativeInt64Env("DT_CIRCUIT_BREAKER_THRESHOLD", DefaultCircuitBreakerThreshold)
	if err != nil {
		return nil, err
	}
	cbCooldownSec, err := parsePositiveInt64Env("DT_CIRCUIT_BREAKER_COOLDOWN_SEC", int64(DefaultCircuitBreakerCooldown/time.Second))
	if err != nil {
		return nil, err
	}
	rateRPS, err := parseNonNegativeFloat64Env("DT_RATE_LIMIT_RPS", 0)
	if err != nil {
		return nil, err
	}

	accountUUID, accountUUIDVar := accountUUIDFromEnv()
	f, err := LoadToolFilterFromEnv()
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		BaseURL:                   os.Getenv("DT_ACCOUNT_BASE_URL"),
		SSOTokenURL:               os.Getenv("DT_SSO_TOKEN_URL"),
		ClientID:                  os.Getenv("DT_OAUTH_CLIENT_ID"),
		ClientSecret:              os.Getenv("DT_OAUTH_CLIENT_SECRET"),
		AccountUUID:               accountUUID,
		accountUUIDVar:            accountUUIDVar,
		Scopes:                    os.Getenv("DT_OAUTH_SCOPES"),
		Debug:                     EnvBool("DT_DEBUG", "DYNATRACE_DEBUG"),
		DynamicToolsets:           EnvBool("DT_DYNAMIC_TOOLSETS", "MCP_DYNAMIC_TOOLSETS") || (f != nil && f.DynamicToolsets),
		HTTPBearerToken:           os.Getenv("MCP_HTTP_BEARER_TOKEN"),
		HTTPStateless:             EnvBool("MCP_HTTP_STATELESS"),
		HTTPJSONResponse:          EnvBool("MCP_HTTP_JSON_RESPONSE"),
		HTTPH2C:                   EnvBool("MCP_HTTP_H2C"),
		EventStoreMaxBytes:        int(eventStoreBytes),
		AllowedHosts:              EnvCSV("MCP_ALLOWED_HOSTS"),
		AllowedOrigins:            EnvCSV("MCP_ALLOWED_ORIGINS"),
		MaxBodyBytes:              maxBody,
		ShutdownGrace:             time.Duration(graceSec) * time.Second,
		CircuitBreakerThreshold:   int(cbThreshold),
		CircuitBreakerCooldown:    time.Duration(cbCooldownSec) * time.Second,
		RateLimitRPS:              rateRPS,
		FlightRecorder:            EnvBool("DT_FLIGHT_RECORDER"),
		FlightRecorderDir:         strings.TrimSpace(os.Getenv("DT_FLIGHT_RECORDER_DIR")),
		PassthroughBearer:         EnvBool("MCP_PASSTHROUGH_BEARER"),
		PublicURL:                 strings.TrimSpace(os.Getenv("MCP_PUBLIC_URL")),
		ResourceMetadataURL:       strings.TrimSpace(os.Getenv("MCP_RESOURCE_METADATA_URL")),
		OIDCIssuerURL:             strings.TrimSpace(os.Getenv("MCP_OIDC_ISSUER_URL")),
		OIDCJWKSURL:               strings.TrimSpace(os.Getenv("MCP_OIDC_JWKS_URL")),
		OIDCAudience:              strings.TrimSpace(os.Getenv("MCP_OIDC_AUDIENCE")),
		JWTHS256Secret:            strings.TrimSpace(os.Getenv("MCP_JWT_HS256_SECRET")),
		RequiredScopes:            EnvCSV("MCP_REQUIRED_SCOPES"),
		TokenExchangeURL:          strings.TrimSpace(os.Getenv("MCP_TOKEN_EXCHANGE_URL")),
		TokenExchangeClientID:     strings.TrimSpace(os.Getenv("MCP_TOKEN_EXCHANGE_CLIENT_ID")),
		TokenExchangeClientSecret: strings.TrimSpace(os.Getenv("MCP_TOKEN_EXCHANGE_CLIENT_SECRET")),
		TokenExchangeAudience:     strings.TrimSpace(os.Getenv("MCP_TOKEN_EXCHANGE_AUDIENCE")),
		TokenExchangeScopes:       EnvCSV("MCP_TOKEN_EXCHANGE_SCOPES"),
		filter:                    f,
		seenTools:                 make(map[string]bool),
	}

	for _, cred := range []struct{ name, value string }{
		{"DT_OAUTH_CLIENT_ID", cfg.ClientID},
		{"DT_OAUTH_CLIENT_SECRET", cfg.ClientSecret},
	} {
		if looksLikePlaceholder(cred.value) {
			slog.Warn("OAuth credential appears to be an unfilled example placeholder", "env", cred.name)
		}
	}

	return cfg, nil
}

func parsePositiveInt64Env(name string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer, got %q", name, raw)
	}
	return v, nil
}

func parseNonNegativeInt64Env(name string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer, got %q", name, raw)
	}
	return v, nil
}

func parseNonNegativeFloat64Env(name string, fallback float64) (float64, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, fmt.Errorf("%s must be a non-negative number, got %q", name, raw)
	}
	return v, nil
}

// Validate checks configuration consistency. OAuth credentials are
// deliberately NOT required here — they are checked lazily on the first API
// call so the server can start (and list tools) before credentials exist.
func (c *Config) Validate() error {
	var err error
	if c.BaseURL, err = NormaliseHTTPSURL(c.BaseURL, "DT_ACCOUNT_BASE_URL"); err != nil {
		return err
	}
	if c.SSOTokenURL != "" && !strings.HasPrefix(c.SSOTokenURL, "https://") {
		return fmt.Errorf("DT_SSO_TOKEN_URL must start with https://: %s", c.SSOTokenURL)
	}
	if (c.ClientID == "") != (c.ClientSecret == "") {
		return errors.New("DT_OAUTH_CLIENT_ID and DT_OAUTH_CLIENT_SECRET must be set together")
	}
	if c.AccountUUID != "" && !uuidRE.MatchString(c.AccountUUID) {
		envVar := c.accountUUIDSource()
		if looksLikePlaceholder(c.AccountUUID) {
			return fmt.Errorf("%s is still the example placeholder %q: replace it with "+
				"your account UUID from Dynatrace Account Management (Account "+
				"Management API page), in 8-4-4-4-12 hexadecimal form such as "+
				"a1b2c3d4-5e6f-7a8b-9c0d-e1f2a3b4c5d6; the urn:dtaccount: prefix is "+
				"accepted and stripped. Unset it to start anyway: tools then require an "+
				"explicit accountId argument",
				envVar, c.AccountUUID)
		}
		return fmt.Errorf("%s must be a UUID in 8-4-4-4-12 hexadecimal form such as "+
			"a1b2c3d4-5e6f-7a8b-9c0d-e1f2a3b4c5d6, optionally prefixed with "+
			"urn:dtaccount:; got %q", envVar, c.AccountUUID)
	}
	if c.PublicURL != "" {
		if c.PublicURL, err = NormaliseHTTPSOrLoopbackURL(c.PublicURL, "MCP_PUBLIC_URL"); err != nil {
			return err
		}
	}
	if c.ResourceMetadataURL != "" {
		if c.ResourceMetadataURL, err = NormaliseHTTPSOrLoopbackURL(c.ResourceMetadataURL, "MCP_RESOURCE_METADATA_URL"); err != nil {
			return err
		}
	}
	if c.OIDCIssuerURL != "" {
		if c.OIDCIssuerURL, err = NormaliseHTTPSOrLoopbackURL(c.OIDCIssuerURL, "MCP_OIDC_ISSUER_URL"); err != nil {
			return err
		}
	}
	if c.OIDCJWKSURL != "" {
		if c.OIDCJWKSURL, err = NormaliseHTTPSOrLoopbackURL(c.OIDCJWKSURL, "MCP_OIDC_JWKS_URL"); err != nil {
			return err
		}
	}
	if strings.TrimSpace(c.TokenExchangeURL) != "" {
		if c.TokenExchangeURL, err = NormaliseHTTPSOrLoopbackURL(c.TokenExchangeURL, "MCP_TOKEN_EXCHANGE_URL"); err != nil {
			return err
		}
		if strings.TrimSpace(c.TokenExchangeClientID) == "" || strings.TrimSpace(c.TokenExchangeClientSecret) == "" {
			return errors.New("MCP_TOKEN_EXCHANGE_CLIENT_ID and MCP_TOKEN_EXCHANGE_CLIENT_SECRET are required when MCP_TOKEN_EXCHANGE_URL is set")
		}
	}
	return nil
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func (c *Config) accountUUIDSource() string {
	if c.accountUUIDVar == "" {
		return "DT_ACCOUNT_UUID"
	}
	return c.accountUUIDVar
}

func looksLikePlaceholder(v string) bool {
	u := strings.ToUpper(strings.TrimSpace(v))
	if u == "" {
		return false
	}
	if strings.HasPrefix(u, "<") && strings.HasSuffix(u, ">") {
		return true
	}
	for _, marker := range []string{
		"REPLACE", "YOUR_", "YOUR-", "CHANGEME", "CHANGE_ME",
		"PLACEHOLDER", "EXAMPLE", "TODO", "XXXX",
	} {
		if strings.Contains(u, marker) {
			return true
		}
	}
	return false
}

// IsEnabled reports whether the named tool should be registered.
func (c *Config) IsEnabled(name string) bool {
	c.seenMu.Lock()
	if c.seenTools == nil {
		c.seenTools = make(map[string]bool)
	}
	c.seenTools[name] = true
	c.seenMu.Unlock()
	return c.filter.IsEnabled(name)
}

// UnknownToolRules returns any tool rules in config.yaml that matched zero known tools.
func (c *Config) UnknownToolRules() []string {
	c.seenMu.Lock()
	known := make(map[string]bool, len(c.seenTools))
	maps.Copy(known, c.seenTools)
	c.seenMu.Unlock()
	return c.filter.UnknownRules(known)
}

// ConfigPath returns the loaded config file path if one was found, or "".
func (c *Config) ConfigPath() string {
	if c.filter == nil || !c.filter.Found {
		return ""
	}
	return c.filter.Path
}

// HasHTTPAuth reports whether at least one inbound Streamable HTTP auth mechanism is configured.
func (c *Config) HasHTTPAuth() bool {
	return strings.TrimSpace(c.HTTPBearerToken) != "" ||
		c.PassthroughBearer ||
		strings.TrimSpace(c.OIDCIssuerURL) != "" ||
		strings.TrimSpace(c.OIDCJWKSURL) != "" ||
		strings.TrimSpace(c.JWTHS256Secret) != ""
}

// GetAppsURL returns the target Dynatrace base URL for RFC 8693 token exchange audience defaults.
func (c *Config) GetAppsURL() string {
	if c.BaseURL == "" {
		return "https://api.dynatrace.com"
	}
	return AppsURL(c.BaseURL)
}

// AuthMethod returns a non-secret identifier for the configured upstream credential mode.
func (c *Config) AuthMethod() string {
	switch {
	case strings.TrimSpace(c.TokenExchangeURL) != "":
		return "oauth2-token-exchange"
	case c.PassthroughBearer && strings.TrimSpace(c.ClientID) == "":
		return "bearer-passthrough"
	case strings.TrimSpace(c.ClientID) != "" && strings.TrimSpace(c.ClientSecret) != "":
		return "oauth2-client-credentials"
	default:
		return "unconfigured"
	}
}
