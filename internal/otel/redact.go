package otel

import (
	"context"
	"regexp"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// maxAttrValueLen bounds every string attribute that leaves this process. It
// matches the Dynatrace dimension-value limit, so a long value is truncated
// here rather than silently dropped at ingest.
const maxAttrValueLen = 250

var (
	// 1. Feature Management SDK keys: preserves public "{token}.{platform}_{geo}_{publicRandom}" and masks secret.
	sdkKeySecretRE = regexp.MustCompile(`(dt[0-9]{2}\.(?:web|mobile|server)_[a-z]{2}_[a-zA-Z0-9]{10,})\.[A-Za-z0-9_-]{20,}`)

	// 2. Dynatrace API, OAuth, and Platform tokens (dt0c01.*, dt0s02.*, dt0s16.*).
	dtFullTokenRE = regexp.MustCompile(`dt0[a-z][0-9]{2}\.[A-Za-z0-9]{4,}\.[A-Za-z0-9]{8,}`)
	dtPartTokenRE = regexp.MustCompile(`dt0[a-z][0-9]{2}\.[A-Za-z0-9]{8,}`)

	// 3. Authorization / Proxy-Authorization / Api-Token header & scheme values.
	authSchemeRE  = regexp.MustCompile(`(?i)(api-token|bearer)\s+[A-Za-z0-9._~+/=-]{8,}`)
	proxyHeaderRE = regexp.MustCompile(`(?i)(proxy-authorization|x-api-key|api-token)\s*:\s*(?:(?:basic|bearer|api-token|digest)\s+)?[^\s"\\,]+`)

	// 4. OAuth / form / URL query secret parameters (intentionally excludes request-token / page-token).
	formSecretRE = regexp.MustCompile(`(?i)(^|[?&#;,\s"])(client_secret|refresh_token|access_token|id_token|code_verifier|password|api-token|token)=([^&\s"\\]+)`)

	// 5. JWTs (SSO / OIDC bearer tokens).
	jwtRE = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}`)

	// 6. JSON string fields whose key names a credential (preserving requestToken, pageToken, etc.).
	jsonStringFieldRE = regexp.MustCompile(`"([A-Za-z0-9_.\-]+)"(\s*:\s*)"((?:[^"\\]|\\.)*)"`)

	// urlRE finds an absolute URL inside free text.
	urlRE = regexp.MustCompile(`https?://[^\s"']+`)

	// anySecretRE is a fast pre-check for free-text credential markers.
	anySecretRE = regexp.MustCompile(`(?i)dt0[a-z][0-9]{2}\.|dt[0-9]{2}\.(?:web|mobile|server)_|api-token|bearer\s|proxy-authorization|x-api-key|client_secret=|access_token=|refresh_token=|id_token=|code_verifier=|password=|token=|eyJ[A-Za-z0-9_-]{10,}\.`)
)

func looksSecret(s string) bool {
	if s == "" {
		return false
	}
	if strings.IndexByte(s, '"') >= 0 && strings.IndexByte(s, ':') >= 0 {
		return true
	}
	return anySecretRE.MatchString(s)
}

// nonSecretTokenNames are non-credential continuation/polling cursors ending in "token"
// that must stay visible in debug output and error messages.
var nonSecretTokenNames = map[string]bool{
	"requesttoken":      true,
	"pagetoken":         true,
	"nextpagetoken":     true,
	"continuationtoken": true,
	"messagetoken":      true,
	"evaluationtoken":   true,
}

func isSecretFieldName(name string) bool {
	n := strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(name))
	if len(n) > 1 && strings.HasSuffix(n, "s") {
		n = strings.TrimSuffix(n, "s")
	}
	switch {
	case strings.Contains(n, "secret"), strings.Contains(n, "password"), strings.Contains(n, "passphrase"):
		return true
	case strings.HasSuffix(n, "privatekey"), strings.HasSuffix(n, "apikey"), strings.HasSuffix(n, "sdkkey"):
		return true
	case strings.HasSuffix(n, "token"):
		return !nonSecretTokenNames[n]
	}
	switch n {
	case "credential", "authorization", "proxyauthorization", "cookie", "setcookie":
		return true
	}
	return false
}

// Redact replaces every credential-shaped run (including Feature Management SDK
// keys, Dynatrace tokens, Authorization/Proxy-Authorization/Api-Token headers,
// OAuth query/form fields, JWTs, JSON secret fields, and JSON arrays of secrets)
// while keeping polling/pagination tokens (such as requestToken) intact.
func Redact(s string) string { return redactString(s) }

func redactMarker(m string) string {
	if len(m) > 8 {
		return m[:8] + "…[redacted]"
	}
	return "[redacted]"
}

func redactString(s string) string {
	if s == "" {
		return s
	}
	s = sdkKeySecretRE.ReplaceAllString(s, "$1.…[redacted]")
	s = dtFullTokenRE.ReplaceAllStringFunc(s, redactMarker)
	s = dtPartTokenRE.ReplaceAllStringFunc(s, redactMarker)
	s = authSchemeRE.ReplaceAllStringFunc(s, redactMarker)
	s = proxyHeaderRE.ReplaceAllStringFunc(s, func(m string) string {
		if idx := strings.IndexByte(m, ':'); idx >= 0 {
			return m[:idx+1] + " [redacted]"
		}
		return "[redacted]"
	})
	s = formSecretRE.ReplaceAllString(s, "$1$2=[redacted]")
	s = jwtRE.ReplaceAllStringFunc(s, redactMarker)

	if strings.IndexByte(s, '"') >= 0 && strings.IndexByte(s, ':') >= 0 {
		s = jsonStringFieldRE.ReplaceAllStringFunc(s, func(m string) string {
			sub := jsonStringFieldRE.FindStringSubmatch(m)
			if len(sub) != 4 || sub[3] == "" || strings.Contains(sub[3], "[redacted]") {
				return m
			}
			if !isSecretFieldName(sub[1]) {
				return m
			}
			return `"` + sub[1] + `"` + sub[2] + `"[redacted]"`
		})
		if strings.IndexByte(s, '[') >= 0 {
			s = redactSecretArrays(s)
		}
	}
	return s
}

// redactSecretArrays masks string literals inside JSON arrays under secret keys
// (e.g. `"tokens": ["s1", "s2"]` or nested arrays) while leaving object elements
// (`"credentials": [{"name": "prod", "password": "..."}]`) to field-level redaction.
func redactSecretArrays(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	var stack []bool // true when enclosing '[' belongs to a secret field

	for i := 0; i < len(s); {
		ch := s[i]
		if ch == '"' {
			end := scanJSONStringEnd(s, i)
			rawLiteral := s[i:end]
			content := ""
			if end >= i+2 && s[end-1] == '"' {
				content = s[i+1 : end-1]
			}
			// Check whether this string is a JSON object key followed by `:` and `[`.
			j := skipASCIIWhitespace(s, end)
			if j < len(s) && s[j] == ':' {
				out.WriteString(rawLiteral)
				k := skipASCIIWhitespace(s, j+1)
				if k < len(s) && s[k] == '[' {
					out.WriteString(s[end : k+1])
					stack = append(stack, isSecretFieldName(content))
					i = k + 1
					continue
				}
				i = end
				continue
			}
			// Value string inside a secret array -> redact non-empty values.
			if len(stack) > 0 && stack[len(stack)-1] && content != "" && !strings.Contains(content, "[redacted]") {
				out.WriteString(`"[redacted]"`)
			} else {
				out.WriteString(rawLiteral)
			}
			i = end
			continue
		}
		switch ch {
		case '[':
			inherit := len(stack) > 0 && stack[len(stack)-1]
			stack = append(stack, inherit)
			out.WriteByte(ch)
		case '{':
			stack = append(stack, false)
			out.WriteByte(ch)
		case ']', '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			out.WriteByte(ch)
		default:
			out.WriteByte(ch)
		}
		i++
	}
	return out.String()
}

func scanJSONStringEnd(s string, start int) int {
	i := start + 1
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
		i++
	}
	return len(s)
}

func skipASCIIWhitespace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func stripURLs(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return urlRE.ReplaceAllStringFunc(s, func(m string) string {
		if i := strings.Index(m[strings.Index(m, "://")+3:], "/"); i >= 0 {
			return m[:strings.Index(m, "://")+3+i] + "/…"
		}
		return m
	})
}

// truncate bounds s to maxAttrValueLen bytes on a valid UTF-8 rune boundary,
// preserving OTLP protobuf validity even when s contains multi-byte runes.
func truncate(s string) string {
	const ellipsis = "…" // 3 bytes in UTF-8
	if len(s) <= maxAttrValueLen {
		return s
	}
	cut := maxAttrValueLen - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + ellipsis
}

type redactingExporter struct{ next sdktrace.SpanExporter }

func (e redactingExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	out := make([]sdktrace.ReadOnlySpan, len(spans))
	for i, s := range spans {
		out[i] = redactSpan(s)
	}
	return e.next.ExportSpans(ctx, out)
}

func (e redactingExporter) Shutdown(ctx context.Context) error { return e.next.Shutdown(ctx) }

type redactedSpan struct {
	sdktrace.ReadOnlySpan
	attrs  []attribute.KeyValue
	status sdktrace.Status
}

func (s redactedSpan) Attributes() []attribute.KeyValue { return s.attrs }
func (s redactedSpan) Status() sdktrace.Status          { return s.status }

func redactSpan(s sdktrace.ReadOnlySpan) sdktrace.ReadOnlySpan {
	in := s.Attributes()
	template := ""
	for _, kv := range in {
		if kv.Key == "url.template" {
			template = kv.Value.AsString()
			break
		}
	}
	out := make([]attribute.KeyValue, 0, len(in))
	for _, kv := range in {
		switch kv.Key {
		case "url.full":
			out = append(out, attribute.String("url.full", safeURL(kv.Value.AsString(), template)))
			continue
		case "url.query":
			continue
		}
		if kv.Value.Type() == attribute.STRING {
			out = append(out, kv.Key.String(truncate(redactString(kv.Value.AsString()))))
			continue
		}
		out = append(out, kv)
	}
	st := s.Status()
	if st.Description != "" {
		st.Description = truncate(redactString(stripURLs(st.Description)))
	}
	return redactedSpan{ReadOnlySpan: s, attrs: out, status: st}
}

func safeURL(raw, template string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return truncate(redactString(raw))
	}
	origin := raw
	if j := strings.IndexByte(raw[i+3:], '/'); j >= 0 {
		origin = raw[:i+3+j]
	} else if j := strings.IndexAny(raw[i+3:], "?#"); j >= 0 {
		origin = raw[:i+3+j]
	}
	if template == "" {
		return truncate(origin + "/…")
	}
	return truncate(origin + template)
}
