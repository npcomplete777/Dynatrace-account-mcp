package safety

import (
	"context"
	"net/http"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestReadOnlyParsing(t *testing.T) {
	for val, want := range map[string]bool{
		"": false, "false": false, "0": false, "off": false, "nonsense": false,
		"true": true, "TRUE": true, "1": true, "yes": true, "on": true, " true ": true,
	} {
		t.Setenv("DT_READ_ONLY", val)
		if got := ReadOnly(); got != want {
			t.Errorf("ReadOnly() with %q = %v, want %v", val, got, want)
		}
	}
}

func TestMode(t *testing.T) {
	t.Setenv("DT_READ_ONLY", "true")
	if got := Mode(); got != "read-only" {
		t.Errorf("Mode() = %q, want %q", got, "read-only")
	}
	t.Setenv("DT_READ_ONLY", "")
	if got := Mode(); got != "read-write" {
		t.Errorf("Mode() = %q, want %q", got, "read-write")
	}
}

func TestIsReadToolFailSafe(t *testing.T) {
	if isReadTool(nil) {
		t.Error("nil tool must not count as read")
	}
	if isReadTool(&mcp.Tool{Name: "x"}) {
		t.Error("missing annotations must not count as read")
	}
	if isReadTool(&mcp.Tool{Name: "x", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false}}) {
		t.Error("ReadOnlyHint false must not count as read")
	}
	if !isReadTool(&mcp.Tool{Name: "x", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}) {
		t.Error("ReadOnlyHint true must count as read")
	}
}

func TestGuardMatrix(t *testing.T) {
	methods := []string{
		http.MethodGet, http.MethodHead, http.MethodPost,
		http.MethodPut, http.MethodPatch, http.MethodDelete, "OPTIONS",
	}
	cases := []struct {
		name     string
		readOnly bool
		fromRead bool
		blocked  map[string]bool
	}{
		{
			name: "read-write mode blocks nothing", readOnly: false, fromRead: false,
			blocked: map[string]bool{},
		},
		{
			name: "read-write mode blocks nothing, even from a read tool", readOnly: false, fromRead: true,
			blocked: map[string]bool{},
		},
		{
			name: "read-only, plain context", readOnly: true, fromRead: false,
			blocked: map[string]bool{
				http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true,
				http.MethodDelete: true, "OPTIONS": true,
			},
		},
		{
			name: "read-only, read-tool context permits POST only", readOnly: true, fromRead: true,
			blocked: map[string]bool{
				http.MethodPut: true, http.MethodPatch: true,
				http.MethodDelete: true, "OPTIONS": true,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.readOnly {
				t.Setenv("DT_READ_ONLY", "true")
			} else {
				t.Setenv("DT_READ_ONLY", "")
			}
			ctx := context.Background()
			if tc.fromRead {
				ctx = context.WithValue(ctx, readToolKey{}, true)
			}
			for _, m := range methods {
				err := Guard(ctx, m, "/platform/document/v1/documents/x")
				if tc.blocked[m] && err == nil {
					t.Errorf("%s must be blocked", m)
				}
				if !tc.blocked[m] && err != nil {
					t.Errorf("%s must pass: %v", m, err)
				}
			}
		})
	}
}

func TestGuardErrorNamesMethodAndPath(t *testing.T) {
	t.Setenv("DT_READ_ONLY", "true")
	err := Guard(context.Background(), http.MethodDelete, "/platform/settings/v1/objects/x")
	if err == nil {
		t.Fatal("expected an error")
	}
	want := "DT_READ_ONLY is enabled: DELETE /platform/settings/v1/objects/x is blocked"
	if err.Error() != want {
		t.Errorf("Guard error = %q, want %q", err, want)
	}
}

func TestFromReadToolDefaultsFalse(t *testing.T) {
	if FromReadTool(context.Background()) {
		t.Error("a plain context must not look like a read tool")
	}
	type otherKey struct{}
	if FromReadTool(context.WithValue(context.Background(), otherKey{}, true)) {
		t.Error("an unrelated context value must not look like a read tool")
	}
}
