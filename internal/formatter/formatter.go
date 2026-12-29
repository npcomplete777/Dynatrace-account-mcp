// Package formatter renders Account Management API responses for MCP clients.
//
// The rendering core — the output cap, the truncation notice and its Meta
// keys, the JSON pretty-printer — is shared with the sibling Dynatrace servers
// (dynatrace-common/dtformat). This package binds it to this server's wording
// so the call sites in tools and client stay unchanged.
package formatter

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// core carries this server's rendering options: the advice sentence that
// closes a truncation notice names the parameters the Account Management tools
// actually accept, reads report an empty body explicitly, and a write
// operation that already reads as a success confirmation is not prefixed
// again (every account call site phrases it as "<op> succeeded").
var core = New(Options{
	NarrowHint:     "Narrow the request (filters, page size) to reduce output.",
	EmptyReadText:  "(empty response)",
	SuccessMarkers: []string{"successfully", "succeeded", "completed"},
})

// TextResult creates a CallToolResult with text content.
func TextResult(text string) *mcp.CallToolResult { return core.Text(text) }

// ErrorResult creates an error CallToolResult.
func ErrorResult(msg string) *mcp.CallToolResult { return core.Error(msg) }

// ReadResult pretty-prints a JSON response body.
func ReadResult(data []byte) *mcp.CallToolResult { return core.Read(data, "", nil) }

// WriteResult creates a result for write operations from response bytes.
func WriteResult(operation string, data []byte) *mcp.CallToolResult {
	return core.Write(operation, data)
}
