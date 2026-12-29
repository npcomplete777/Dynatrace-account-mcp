package formatter

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The rendering core is tested in  What matters here is that this
// server's wrappers stay wired to the options its output was built around:
// the truncation wording, the empty-read text and the success markers.

func resultText(t *testing.T, r *mcp.CallToolResult) string {
	t.Helper()
	if r == nil {
		t.Fatal("result is nil")
	}
	if len(r.Content) == 0 {
		t.Fatal("result has no content")
	}
	tc, ok := r.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected *mcp.TextContent, got %T", r.Content[0])
	}
	return tc.Text
}

func TestTextResult(t *testing.T) {
	r := TextResult("hello")
	if r.IsError {
		t.Error("TextResult must not set IsError")
	}
	if got := resultText(t, r); got != "hello" {
		t.Errorf("got %q, want %q", got, "hello")
	}
	if r.Meta != nil {
		t.Errorf("expected no Meta on an untruncated result, got %v", r.Meta)
	}
}

func TestTextResult_TruncatesWithTheAccountHint(t *testing.T) {
	in := strings.Repeat("a", DefaultMaxResultBytes+5_000)
	r := TextResult(in)
	got := resultText(t, r)
	const hint = "Narrow the request (filters, page size) to reduce output."
	if !strings.Contains(got, hint) {
		t.Errorf("truncation notice does not carry this server's hint %q:\n%s", hint, got[len(got)-200:])
	}
	body := got[:strings.Index(got, "\n\n[Output truncated")]
	if len(body) > DefaultMaxResultBytes {
		t.Errorf("retained body %d bytes exceeds cap %d", len(body), DefaultMaxResultBytes)
	}
	if !r.Meta[MetaTruncated].(bool) {
		t.Error("expected Meta to flag the result as truncated")
	}
	if r.Meta[MetaOriginalBytes] != len(in) {
		t.Errorf("expected original size %d in Meta, got %v", len(in), r.Meta[MetaOriginalBytes])
	}
}

func TestErrorResult(t *testing.T) {
	r := ErrorResult("boom")
	if !r.IsError {
		t.Error("ErrorResult must set IsError")
	}
	if got := resultText(t, r); got != "boom" {
		t.Errorf("got %q, want %q", got, "boom")
	}
}

func TestErrorResult_Bounded(t *testing.T) {
	// client.Request embeds a non-JSON error body verbatim (proxy/WAF pages).
	in := "API error 502: " + strings.Repeat("x", 2_000_000)
	got := resultText(t, ErrorResult(in))
	if len(got) > DefaultMaxErrorBytes+200 {
		t.Errorf("error text not bounded: %d bytes", len(got))
	}
	if !strings.Contains(got, "API error 502") {
		t.Error("expected the head of the error to survive truncation")
	}
}

func TestReadResult(t *testing.T) {
	t.Run("empty body", func(t *testing.T) {
		if got := resultText(t, ReadResult(nil)); got != "(empty response)" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("pretty prints", func(t *testing.T) {
		got := resultText(t, ReadResult([]byte(`{"a":1}`)))
		if !strings.Contains(got, "\n  \"a\": 1") {
			t.Errorf("expected indented JSON, got %q", got)
		}
	})
	t.Run("non-JSON passes through", func(t *testing.T) {
		if got := resultText(t, ReadResult([]byte("not json"))); got != "not json" {
			t.Errorf("got %q", got)
		}
	})
}

func TestWriteResult(t *testing.T) {
	tests := []struct {
		name      string
		operation string
		want      string
	}{
		// every account call site phrases the operation as "<op> succeeded"
		{"already reports success", "policy boundary delete succeeded", "policy boundary delete succeeded"},
		{"already says successfully", "deleted successfully", "deleted successfully"},
		{"bulk completed", "bulk delete completed", "bulk delete completed"},
		{"bare fragment gets the prefix", "created user", "Successfully created user"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resultText(t, WriteResult(tt.operation, nil)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWriteResult_WithBody(t *testing.T) {
	got := resultText(t, WriteResult("created", []byte(`{"id":"1"}`)))
	if !strings.Contains(got, "\"id\": \"1\"") {
		t.Errorf("expected the response body to be rendered, got %q", got)
	}
}
