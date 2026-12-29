package mcpfeatures_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/config"
	"dynatrace-account-mcp/internal/mcpfeatures"
)

func TestEmbeddedSkillsPromptsAndResources(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "4.0.0"}, &mcp.ServerOptions{
		CompletionHandler: mcpfeatures.CompletionHandler(),
	})
	mcpfeatures.Register(s, nil, &config.Config{AccountUUID: "11111111-2222-3333-4444-555555555555"})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer ss.Close()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cs.Close()

	idx, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "dynatrace://skills/index"})
	if err != nil || len(idx.Contents) == 0 || !strings.Contains(idx.Contents[0].Text, "dynatrace-mcp-router") {
		t.Fatalf("ReadResource(skills/index): err=%v", err)
	}

	info, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "dynatrace://account/info"})
	if err != nil || !strings.Contains(info.Contents[0].Text, "11111111-2222-3333-4444-555555555555") {
		t.Fatalf("ReadResource(account/info): err=%v", err)
	}

	router, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "dynatrace://skills/dynatrace-mcp-router"})
	if err != nil || !strings.Contains(router.Contents[0].Text, "Dynatrace MCP Router") {
		t.Fatalf("ReadResource(dynatrace-mcp-router): err=%v", err)
	}

	if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "dynatrace://skills/..%2FVERSION"}); err == nil {
		t.Fatal("expected traversal URI to be rejected")
	}

	prompts, err := cs.ListPrompts(ctx, nil)
	if err != nil || len(prompts.Prompts) != 6 {
		t.Fatalf("ListPrompts count=%d err=%v, want 6", len(prompts.Prompts), err)
	}
}
