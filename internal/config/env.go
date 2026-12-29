package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// Env returns the value of the first named environment variable that is set
// to a non-empty value, or "" when none is.
func Env(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

// EnvBool reports whether any of the named environment variables is set to a
// truthy value (true, 1, yes, on — case-insensitive, surrounding space ignored).
func EnvBool(names ...string) bool {
	for _, n := range names {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(n))) {
		case "true", "1", "yes", "on":
			return true
		}
	}
	return false
}

// EnvCSV splits a comma-separated environment variable into trimmed, non-empty
// entries.
func EnvCSV(names ...string) []string {
	raw := strings.TrimSpace(Env(names...))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// NormaliseHTTPSURL trims surrounding whitespace and trailing "/" characters
// from v and validates that the result is a clean https:// base URL with a
// valid host and no embedded credentials, query string, or fragment.
func NormaliseHTTPSURL(v, envName string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	v = strings.TrimRight(v, "/")
	if !strings.HasPrefix(v, "https://") {
		return v, fmt.Errorf("%s must start with https://: %s", envName, v)
	}
	u, err := url.Parse(v)
	if err != nil {
		return v, fmt.Errorf("%s is not a valid URL (%s): %w", envName, v, err)
	}
	if u.Host == "" {
		return v, fmt.Errorf("%s has no host: %s", envName, v)
	}
	if u.User != nil {
		return v, fmt.Errorf("%s must not contain embedded userinfo credentials", envName)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return v, fmt.Errorf("%s must not contain query parameters or fragments: %s", envName, v)
	}
	return v, nil
}

// NormaliseHTTPSOrLoopbackURL behaves identically to NormaliseHTTPSURL for all
// network hosts, while permitting http://127.0.0.1, http://[::1], and
// http://localhost for local sidecars and integration tests.
func NormaliseHTTPSOrLoopbackURL(v, envName string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if strings.HasPrefix(v, "http://") {
		trimmed := strings.TrimRight(v, "/")
		u, err := url.Parse(trimmed)
		if err == nil && u.User == nil && u.RawQuery == "" && u.Fragment == "" {
			host := u.Hostname()
			if strings.EqualFold(host, "localhost") {
				return trimmed, nil
			}
			if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
				return trimmed, nil
			}
		}
	}
	return NormaliseHTTPSURL(v, envName)
}

// AppsURL maps a Dynatrace SaaS environment URL to the apps host that serves
// the /platform endpoints: https://<id>.live.dynatrace.com becomes
// https://<id>.apps.dynatrace.com. Also maps sprint/dev classic subdomains
// (.sprint.dynatracelabs.com -> .sprint.apps.dynatracelabs.com,
// .dev.dynatracelabs.com -> .dev.apps.dynatracelabs.com) when not already on apps.
func AppsURL(base string) string {
	if strings.Contains(base, ".apps.dynatrace.com") || strings.Contains(base, ".apps.dynatracelabs.com") {
		return base
	}
	if strings.Contains(base, ".live.dynatrace.com") {
		return strings.Replace(base, ".live.dynatrace.com", ".apps.dynatrace.com", 1)
	}
	if strings.Contains(base, ".sprint.dynatracelabs.com") {
		return strings.Replace(base, ".sprint.dynatracelabs.com", ".sprint.apps.dynatracelabs.com", 1)
	}
	if strings.Contains(base, ".dev.dynatracelabs.com") {
		return strings.Replace(base, ".dev.dynatracelabs.com", ".dev.apps.dynatracelabs.com", 1)
	}
	return base
}

// ExtractEnvID derives the Dynatrace environment ID from a SaaS or ActiveGate
// base URL (e.g. "nxy41179" from "https://nxy41179.apps.dynatrace.com" or
// "https://ag.example.com/e/nxy41179"). Returns "" if none can be inferred.
func ExtractEnvID(base string) string {
	if explicit := strings.TrimSpace(Env("DT_ENVIRONMENT_ID", "DYNATRACE_ENVIRONMENT_ID")); explicit != "" {
		return explicit
	}
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Host == "" {
		return ""
	}
	// Managed / ActiveGate path form: /e/<env-id>
	if idx := strings.Index(u.Path, "/e/"); idx >= 0 {
		rest := strings.TrimPrefix(u.Path[idx:], "/e/")
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			rest = rest[:slash]
		}
		if rest != "" {
			return rest
		}
	}
	host := u.Hostname()
	for _, suffix := range []string{
		".apps.dynatrace.com",
		".live.dynatrace.com",
		".sprint.apps.dynatracelabs.com",
		".sprint.dynatracelabs.com",
		".dev.apps.dynatracelabs.com",
		".dev.dynatracelabs.com",
	} {
		if before, ok := strings.CutSuffix(host, suffix); ok {
			id := before
			if id != "" && !strings.Contains(id, ".") {
				return id
			}
		}
	}
	return ""
}
