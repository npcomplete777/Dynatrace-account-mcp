package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/client"
	"dynatrace-account-mcp/internal/config"
	"dynatrace-account-mcp/internal/safety"
	"dynatrace-account-mcp/internal/toolname"
	"dynatrace-account-mcp/internal/version"
)

// WhoamiInput is the whoami tool input.
type WhoamiInput struct {
	Verify bool `json:"verify,omitempty" jsonschema:"Also perform one cheap authenticated GET to confirm the credentials are live"`
}

// WhoamiOutput is the typed StructuredContent payload returned by dt_ac_whoami.
type WhoamiOutput struct {
	Environment     string `json:"environment"`
	AccountUUID     string `json:"accountUuid,omitempty"`
	Family          string `json:"family"`
	Version         string `json:"version"`
	ToolPrefix      string `json:"toolPrefix"`
	ReadOnly        bool   `json:"readOnly"`
	DynamicToolsets bool   `json:"dynamicToolsets"`
	AuthMode        string `json:"authMode,omitempty"`
	TokenValid      *bool  `json:"tokenValid,omitempty"`
	VerifyProbe     string `json:"verifyProbe,omitempty"`
	VerifyError     string `json:"verifyError,omitempty"`
}

// RegisterWhoamiTools registers the whoami introspection tool.
func RegisterWhoamiTools(server *mcp.Server, dtClient *client.Client, isEnabled func(string) bool, environment string) {
	RegisterWhoamiToolsWithConfig(server, dtClient, isEnabled, environment, nil)
}

// RegisterWhoamiToolsWithConfig registers dt_ac_whoami with full v4 server metadata.
func RegisterWhoamiToolsWithConfig(server *mcp.Server, dtClient *client.Client, isEnabled func(string) bool, environment string, cfg *config.Config) {
	if !isEnabled("dt_ac_whoami") {
		return
	}
	safety.AddTool(server, &mcp.Tool{
		Name:        toolname.Name("dt_ac_whoami"),
		Description: "Report which Dynatrace account this server is bound to, its version, auth mode, dynamic toolset posture, active TOOL_PREFIX, and whether DT_READ_ONLY is enabled. Set verify=true to also confirm the credentials with one cheap API call.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest, input WhoamiInput) (*mcp.CallToolResult, WhoamiOutput, error) {
		out := WhoamiOutput{
			Environment: environment,
			Family:      "account",
			Version:     version.Short(),
			ToolPrefix:  toolname.Prefix(),
			ReadOnly:    safety.ReadOnly(),
		}
		if dtClient != nil {
			out.AccountUUID = dtClient.AccountUUID()
		}
		if cfg != nil {
			out.DynamicToolsets = cfg.DynamicToolsets
			out.AuthMode = cfg.AuthMethod()
			if out.AccountUUID == "" {
				out.AccountUUID = cfg.AccountUUID
			}
		}
		if input.Verify && dtClient != nil {
			probe := "/ref/v1/time-zones"
			if uuid := dtClient.AccountUUID(); uuid != "" {
				probe = fmt.Sprintf("/iam/v1/accounts/%s/limits", url.PathEscape(uuid))
			}
			out.VerifyProbe = probe
			if _, err := dtClient.GET(ctx, probe, url.Values{}); err != nil {
				valid := false
				out.TokenValid = &valid
				out.VerifyError = err.Error()
			} else {
				valid := true
				out.TokenValid = &valid
			}
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: string(b)}},
			StructuredContent: out,
		}, out, nil
	})
}
