package otel

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzRedactAndTruncate(f *testing.F) {
	seeds := []string{
		"Authorization: Bearer dt0c01.PUBLIC1234.SECRET5678901234",
		"token=dt0s16.ABCDEF12.GHIJKLMNOPQRSTUV",
		"client_secret=my-super-secret&grant_type=client_credentials",
		"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl",
		strings.Repeat("日本語テスト", 100),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, in string) {
		redacted := Redact(in)
		if strings.Contains(in, "dt0c01.PUBLIC1234.SECRET5678901234") &&
			strings.Contains(redacted, "SECRET5678901234") {
			t.Fatalf("Redact leaked known secret in %q", redacted)
		}
		tr := truncate(redacted)
		if len(tr) > maxAttrValueLen {
			t.Fatalf("truncate len = %d, exceeds maxAttrValueLen %d", len(tr), maxAttrValueLen)
		}
		if utf8.ValidString(redacted) && !utf8.ValidString(tr) {
			t.Fatalf("truncate produced invalid UTF-8 from valid string")
		}
	})
}

func FuzzTemplateBoundedCardinality(f *testing.F) {
	seeds := []string{
		"/platform/storage/query/v1/query:execute",
		"/platform/automation/v1/workflows/9f8e7d6c-5b4a-3210-fedc-ba9876543210?adminAccess=true",
		"/platform/classic/environment-api/v2/entities/SERVICE-1234567890ABCDEF",
		"/unknown/random/path/123456?secret=dt0c01.AAAA.BBBBBBBBBB",
	}
	for _, s := range seeds {
		f.Add("GET", s)
	}

	f.Fuzz(func(t *testing.T, method, rawPath string) {
		tmpl, _ := Template(method, rawPath)
		if strings.Contains(tmpl, "?") {
			t.Fatalf("Template leaked query string: %q", tmpl)
		}
	})
}
