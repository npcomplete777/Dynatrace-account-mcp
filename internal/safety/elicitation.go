package safety

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/otel"
)

// ElicitDestructiveEnabled reports whether protocol-level human-in-the-loop
// confirmation (MCP Form Elicitation) is enabled for tools annotated with
// DestructiveHint: true when the connected client advertises elicitation
// capability. Defaults to true; set DT_ELICIT_DESTRUCTIVE=false to disable.
func ElicitDestructiveEnabled() bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("DT_ELICIT_DESTRUCTIVE")))
	switch raw {
	case "false", "0", "no", "off":
		return false
	default:
		return true
	}
}

func isDestructiveTool(t *mcp.Tool) bool {
	return t != nil &&
		t.Annotations != nil &&
		!t.Annotations.ReadOnlyHint &&
		t.Annotations.DestructiveHint != nil &&
		*t.Annotations.DestructiveHint
}

func clientSupportsFormElicitation(req *mcp.CallToolRequest) bool {
	if req == nil || req.Session == nil {
		return false
	}
	initParams := req.Session.InitializeParams()
	if initParams == nil || initParams.Capabilities == nil || initParams.Capabilities.Elicitation == nil {
		return false
	}
	caps := initParams.Capabilities.Elicitation
	// Per go-sdk Elicit semantics: Form != nil, or both Form and URL nil (backward-compat form support).
	return caps.Form != nil || caps.URL == nil
}

var destructiveConfirmSchema = &jsonschema.Schema{
	Type: "object",
	Properties: map[string]*jsonschema.Schema{
		"confirm": {
			Type:        "boolean",
			Title:       "Confirm destructive Dynatrace operation",
			Description: "Set to true to authorize executing this irreversible or state-deleting action.",
		},
	},
	Required: []string{"confirm"},
}

// confirmDestructive requests interactive human approval via MCP Form Elicitation
// when enabled and supported by the client session. Returns (nil, true) if
// execution may proceed, or (rejectionResult, false) if declined/cancelled.
func confirmDestructive(ctx context.Context, req *mcp.CallToolRequest, toolName string) (*mcp.CallToolResult, bool) {
	if !ElicitDestructiveEnabled() || !clientSupportsFormElicitation(req) {
		return nil, true
	}
	res, err := req.Session.Elicit(ctx, &mcp.ElicitParams{
		Mode:            "form",
		Message:         fmt.Sprintf("Confirm destructive Dynatrace operation %q? This action may permanently delete or overwrite tenant state.", toolName),
		RequestedSchema: destructiveConfirmSchema,
	})
	if err != nil {
		// In stateless HTTP mode, server->client requests fail immediately; if a
		// transport cannot carry elicitation despite capability advertisement, log
		// and fail closed so destructive actions are never silently bypassed.
		otel.Logger().WarnContext(ctx, "destructive tool elicitation failed",
			"tool", toolName, "err", err)
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{
				Text: fmt.Sprintf("Destructive operation %q blocked: interactive confirmation failed (%v). Ask the user to confirm or run this action directly.", toolName, err),
			}},
		}, false
	}
	if res == nil || res.Action != "accept" {
		action := "cancel"
		if res != nil && res.Action != "" {
			action = res.Action
		}
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{
				Text: fmt.Sprintf("Destructive operation %q aborted by user (action=%s).", toolName, action),
			}},
		}, false
	}
	confirmed, _ := res.Content["confirm"].(bool)
	if !confirmed {
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{
				Text: fmt.Sprintf("Destructive operation %q aborted: confirmation checkbox was not approved.", toolName),
			}},
		}, false
	}
	return nil, true
}
