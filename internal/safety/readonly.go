// Package safety provides DT_READ_ONLY enforcement for the Dynatrace Platform
// MCP server. When DT_READ_ONLY is set to a truthy value, tools that are not
// explicitly annotated read-only are never registered — they are absent from
// the session entirely — and the HTTP client refuses mutating requests as a
// backstop. Dynatrace implements some reads as POST (DQL, validators,
// lookups, segments), so the backstop permits POST only when the request
// context originates from a read-annotated tool handler; PUT, PATCH, and
// DELETE are always refused in read-only mode.
package safety

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/otel"
)

// ReadOnly reports whether DT_READ_ONLY is set to a truthy value (true, 1,
// yes, on — case-insensitive). Default is off.
func ReadOnly() bool {
	return truthy(os.Getenv("DT_READ_ONLY"))
}

// Mode names the current enforcement mode for whoami output and telemetry:
// "read-only" when DT_READ_ONLY is truthy, "read-write" otherwise.
func Mode() string {
	if ReadOnly() {
		return "read-only"
	}
	return "read-write"
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// isReadTool is fail-safe: a tool counts as a read only when it is explicitly
// annotated ReadOnlyHint: true. A missing annotation means write.
func isReadTool(t *mcp.Tool) bool {
	return t != nil && t.Annotations != nil && t.Annotations.ReadOnlyHint
}

type readToolKey struct{}

// FromReadTool reports whether ctx originated from a tool handler that was
// registered with ReadOnlyHint: true.
func FromReadTool(ctx context.Context) bool {
	ok, _ := ctx.Value(readToolKey{}).(bool)
	return ok
}

// AddTool wraps mcp.AddTool with read-only enforcement, read-context tagging
// (for idempotent POST retry safety in both read-only and read-write modes),
// protocol-level elicitation for destructive tools, and OTel metadata registration.
func AddTool[In, Out any](s *mcp.Server, t *mcp.Tool, h mcp.ToolHandlerFor[In, Out]) {
	read := isReadTool(t)
	destructive := isDestructiveTool(t)
	toolName := ""
	if t != nil {
		toolName = t.Name
		otel.RegisterTool(t.Name, read)
	}
	if ReadOnly() {
		if !read {
			countSkipped()
			if debugEnabled() && toolName != "" {
				otel.Logger().Debug("DT_READ_ONLY: skipping write tool", "tool", toolName)
			}
			return
		}
		countRegistered()
	}
	if read {
		mcp.AddTool(s, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
			ctx = withActiveCall(context.WithValue(ctx, readToolKey{}, true), req)
			return h(ctx, req, in)
		})
		return
	}
	if destructive {
		mcp.AddTool(s, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
			ctx = withActiveCall(ctx, req)
			if denied, ok := confirmDestructive(ctx, req, toolName); !ok {
				var zero Out
				return denied, zero, nil
			}
			return h(ctx, req, in)
		})
		return
	}
	mcp.AddTool(s, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		return h(withActiveCall(ctx, req), req, in)
	})
}

// Guard returns an error when read-only mode must block an outgoing request:
// every PUT/PATCH/DELETE, and any POST that did not originate from a
// read-annotated tool. GET and HEAD are always allowed.
func Guard(ctx context.Context, method, path string) error {
	if !ReadOnly() {
		return nil
	}
	switch method {
	case http.MethodGet, http.MethodHead:
		return nil
	case http.MethodPost:
		if FromReadTool(ctx) {
			return nil
		}
	}
	tmpl, _ := otel.Template(method, path)
	otel.RecordReadOnlyBlocked(ctx, method, tmpl)
	return fmt.Errorf("DT_READ_ONLY is enabled: %s %s is blocked", method, path)
}

var (
	countsMu       sync.Mutex
	registeredRead int
	skippedWrite   int
)

func countRegistered() {
	countsMu.Lock()
	registeredRead++
	countsMu.Unlock()
}

func countSkipped() {
	countsMu.Lock()
	skippedWrite++
	countsMu.Unlock()
}

// RegisteredTools reports how many read-annotated tools AddTool registered
// while read-only mode was active.
func RegisteredTools() int {
	countsMu.Lock()
	defer countsMu.Unlock()
	return registeredRead
}

// SkippedTools reports how many write tools AddTool skipped while read-only
// mode was active.
func SkippedTools() int {
	countsMu.Lock()
	defer countsMu.Unlock()
	return skippedWrite
}

func debugEnabled() bool {
	return truthy(os.Getenv("DYNATRACE_DEBUG")) || truthy(os.Getenv("DT_DEBUG"))
}
