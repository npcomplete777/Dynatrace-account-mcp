// Package toolsets organizes all Dynatrace Account Management tools into
// domain-scoped toolsets and supports progressive in-session activation via
// MCP notifications/tools/list_changed when DT_DYNAMIC_TOOLSETS=true.
package toolsets

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/client"
	"dynatrace-account-mcp/internal/config"
	"dynatrace-account-mcp/internal/safety"
	"dynatrace-account-mcp/internal/toolname"
	"dynatrace-account-mcp/internal/tools"
)

type Spec struct {
	Name        string
	Description string
	CoreDefault bool
	register    func(s *mcp.Server, c *client.Client, isEnabled func(string) bool)
}

func catalog() []Spec {
	return []Spec{
		{
			Name:        "environments",
			Description: "Dynatrace SaaS/Managed environments, clusters, and environment IP allowlists",
			CoreDefault: true,
			register:    tools.RegisterEnvironmentsTools,
		},
		{
			Name:        "subscriptions",
			Description: "DPS & Classic subscriptions, usage, cost, forecast, rate cards, and cost allocation breakdowns",
			CoreDefault: true,
			register:    tools.RegisterSubscriptionsTools,
		},
		{
			Name:        "misc",
			Description: "Account limits, audit logs, time zones, and geographic/reference lookups",
			CoreDefault: true,
			register:    tools.RegisterMiscTools,
		},
		{
			Name:        "users",
			Description: "Account users, user creation/removal, and user group memberships",
			CoreDefault: false,
			register:    tools.RegisterUsersTools,
		},
		{
			Name:        "groups",
			Description: "IAM groups, group members, and legacy group permissions",
			CoreDefault: false,
			register:    tools.RegisterGroupsTools,
		},
		{
			Name:        "policies",
			Description: "IAM policy definitions, policy validation, overviews, and effective permission resolution",
			CoreDefault: false,
			register:    tools.RegisterPoliciesTools,
		},
		{
			Name:        "bindings",
			Description: "IAM policy-to-group bindings across account, environment, and global levels",
			CoreDefault: false,
			register:    tools.RegisterBindingsTools,
		},
		{
			Name:        "boundaries",
			Description: "IAM policy boundaries restricting group policy scope",
			CoreDefault: false,
			register:    tools.RegisterBoundariesTools,
		},
		{
			Name:        "serviceusers",
			Description: "OAuth2 service users (automation & API integration identities)",
			CoreDefault: false,
			register:    tools.RegisterServiceusersTools,
		},
		{
			Name:        "platformtokens",
			Description: "Account-scoped Platform token generation, status, expiration, and revocation",
			CoreDefault: false,
			register:    tools.RegisterPlatformtokensTools,
		},
		{
			Name:        "settings",
			Description: "Account FinOps cost centers and product allocation settings",
			CoreDefault: false,
			register:    tools.RegisterSettingsTools,
		},
	}
}

func RegisterAll(s *mcp.Server, c *client.Client, cfg *config.Config) {
	isEnabled := func(string) bool { return true }
	accountEnv := ""
	if cfg != nil {
		isEnabled = cfg.IsEnabled
		accountEnv = cfg.AccountUUID
	}
	for _, ts := range catalog() {
		ts.register(s, c, isEnabled)
	}
	tools.RegisterWhoamiToolsWithConfig(s, c, isEnabled, accountEnv, cfg)
}

func WarmKnownTools(c *client.Client, cfg *config.Config, cache *mcp.SchemaCache) {
	if cfg == nil {
		return
	}
	probe := mcp.NewServer(
		&mcp.Implementation{Name: "dynatrace-account-mcp-warmup", Version: "0"},
		&mcp.ServerOptions{SchemaCache: cache},
	)
	RegisterAll(probe, c, cfg)
}

type ToolsetStatus struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	CoreDefault bool   `json:"coreDefault"`
}

type ToolsetsListOutput struct {
	DynamicMode bool            `json:"dynamicMode"`
	ActiveCount int             `json:"activeCount"`
	TotalCount  int             `json:"totalCount"`
	Toolsets    []ToolsetStatus `json:"toolsets"`
}

type EnableToolsetInput struct {
	Toolset string `json:"toolset" jsonschema:"Domain toolset name to enable (users, groups, policies, bindings, boundaries, serviceusers, platformtokens, environments, subscriptions, settings, misc, or 'all')"`
}

type EnableToolsetOutput struct {
	Activated     []string `json:"activated"`
	AlreadyActive []string `json:"alreadyActive,omitempty"`
	ActiveTotal   int      `json:"activeTotal"`
	Message       string   `json:"message"`
}

func RegisterDynamic(s *mcp.Server, c *client.Client, cfg *config.Config) {
	specs := catalog()
	isEnabled := func(string) bool { return true }
	accountEnv := ""
	if cfg != nil {
		isEnabled = cfg.IsEnabled
		accountEnv = cfg.AccountUUID
	}

	var mu sync.Mutex
	active := make(map[string]bool, len(specs))
	tools.RegisterWhoamiToolsWithConfig(s, c, isEnabled, accountEnv, cfg)

	for _, ts := range specs {
		if ts.CoreDefault {
			ts.register(s, c, isEnabled)
			active[ts.Name] = true
		}
	}

	safety.AddTool(s, &mcp.Tool{
		Name:        toolname.Name("dt_ac_toolsets_list"),
		Description: "List all Dynatrace Account Management domain toolsets and whether each is currently active in this MCP session.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(false)},
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, ToolsetsListOutput, error) {
		mu.Lock()
		defer mu.Unlock()
		out := ToolsetsListOutput{DynamicMode: true, TotalCount: len(specs), Toolsets: make([]ToolsetStatus, 0, len(specs))}
		for _, ts := range specs {
			en := active[ts.Name]
			if en {
				out.ActiveCount++
			}
			out.Toolsets = append(out.Toolsets, ToolsetStatus{
				Name: ts.Name, Description: ts.Description, Enabled: en, CoreDefault: ts.CoreDefault,
			})
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}, StructuredContent: out}, out, nil
	})

	safety.AddTool(s, &mcp.Tool{
		Name:        toolname.Name("dt_ac_toolset_enable"),
		Description: "Dynamically enable one or more Dynatrace Account Management domain toolsets (or 'all') in the current MCP session.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(false)},
	}, func(_ context.Context, _ *mcp.CallToolRequest, in EnableToolsetInput) (*mcp.CallToolResult, EnableToolsetOutput, error) {
		raw := strings.ToLower(strings.TrimSpace(in.Toolset))
		if raw == "" {
			msg := "Error: toolset is required (pass a domain name or 'all')"
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: msg}}, IsError: true}, EnableToolsetOutput{Message: msg}, nil
		}
		var requested []string
		if raw == "all" || raw == "*" {
			for _, ts := range specs {
				requested = append(requested, ts.Name)
			}
		} else {
			for part := range strings.SplitSeq(raw, ",") {
				if p := strings.TrimSpace(part); p != "" {
					requested = append(requested, p)
				}
			}
		}

		specMap := make(map[string]Spec, len(specs))
		var validNames []string
		for _, ts := range specs {
			specMap[ts.Name] = ts
			validNames = append(validNames, ts.Name)
		}
		for _, reqName := range requested {
			if _, ok := specMap[reqName]; !ok {
				msg := fmt.Sprintf("Error: unknown toolset %q; valid toolsets: %s (or \"all\")", reqName, strings.Join(validNames, ", "))
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: msg}}, IsError: true}, EnableToolsetOutput{Message: msg}, nil
			}
		}

		mu.Lock()
		defer mu.Unlock()
		var activated, already []string
		for _, reqName := range requested {
			if active[reqName] {
				already = append(already, reqName)
				continue
			}
			specMap[reqName].register(s, c, isEnabled)
			active[reqName] = true
			activated = append(activated, reqName)
		}
		slices.Sort(activated)
		slices.Sort(already)
		out := EnableToolsetOutput{
			Activated:     activated,
			AlreadyActive: already,
			ActiveTotal:   len(active),
			Message:       fmt.Sprintf("Enabled toolset(s): %v (%d/%d active).", activated, len(active), len(specs)),
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}, StructuredContent: out}, out, nil
	})
}
