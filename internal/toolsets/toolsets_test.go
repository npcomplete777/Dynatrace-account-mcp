package toolsets_test

import (
	"context"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/client"
	"dynatrace-account-mcp/internal/config"
	"dynatrace-account-mcp/internal/toolname"
	"dynatrace-account-mcp/internal/toolsets"
)

func TestDynamicToolsetActivationAndFullInventory(t *testing.T) {
	toolname.Init("dt_ac_")
	c := client.NewClient(client.Config{AccountUUID: "11111111-2222-3333-4444-555555555555"})

	fullSrv := mcp.NewServer(&mcp.Implementation{Name: "full", Version: "4.0.0"}, nil)
	toolsets.RegisterAll(fullSrv, c, &config.Config{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ct1, st1 := mcp.NewInMemoryTransports()
	ss1, err := fullSrv.Connect(ctx, st1, nil)
	if err != nil {
		t.Fatalf("full connect: %v", err)
	}
	defer ss1.Close()
	cs1, err := mcp.NewClient(&mcp.Implementation{Name: "c1", Version: "0"}, nil).Connect(ctx, ct1, nil)
	if err != nil {
		t.Fatalf("client1 connect: %v", err)
	}
	defer cs1.Close()

	fullList, err := cs1.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("full ListTools: %v", err)
	}
	if len(fullList.Tools) != 85 {
		t.Fatalf("RegisterAll tool count = %d, want 85", len(fullList.Tools))
	}

	dynSrv := mcp.NewServer(&mcp.Implementation{Name: "dyn", Version: "4.0.0"}, nil)
	toolsets.RegisterDynamic(dynSrv, c, &config.Config{DynamicToolsets: true})
	ct2, st2 := mcp.NewInMemoryTransports()
	ss2, err := dynSrv.Connect(ctx, st2, nil)
	if err != nil {
		t.Fatalf("dyn connect: %v", err)
	}
	defer ss2.Close()
	cs2, err := mcp.NewClient(&mcp.Implementation{Name: "c2", Version: "0"}, nil).Connect(ctx, ct2, nil)
	if err != nil {
		t.Fatalf("client2 connect: %v", err)
	}
	defer cs2.Close()

	coreList, err := cs2.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("core ListTools: %v", err)
	}
	if len(coreList.Tools) >= len(fullList.Tools) {
		t.Fatalf("dynamic core should expose fewer tools than full (%d vs %d)", len(coreList.Tools), len(fullList.Tools))
	}

	if _, err := cs2.CallTool(ctx, &mcp.CallToolParams{
		Name:      "dt_ac_toolset_enable",
		Arguments: map[string]any{"toolset": "all"},
	}); err != nil {
		t.Fatalf("enable all: %v", err)
	}

	afterList, err := cs2.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("after ListTools: %v", err)
	}
	// 85 domain tools + 2 dynamic toolset control tools = 87
	if len(afterList.Tools) != 87 {
		t.Fatalf("after enabling all toolsets got %d tools, want 87", len(afterList.Tools))
	}
}
