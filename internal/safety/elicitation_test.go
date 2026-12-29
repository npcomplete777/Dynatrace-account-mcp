package safety_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/safety"
)

func TestFromReadToolInReadWriteMode(t *testing.T) {
	t.Setenv("DT_READ_ONLY", "false")

	var readTagged, writeTagged atomic.Bool
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	safety.AddTool(s, &mcp.Tool{
		Name:        "dql_read_post",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		readTagged.Store(safety.FromReadTool(ctx))
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil, nil
	})
	safety.AddTool(s, &mcp.Tool{
		Name:        "workflow_create",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(false)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		writeTagged.Store(safety.FromReadTool(ctx))
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer ss.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "client", Version: "0"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cs.Close()

	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "dql_read_post"}); err != nil {
		t.Fatalf("CallTool dql_read_post: %v", err)
	}
	if !readTagged.Load() {
		t.Fatal("FromReadTool(ctx) = false on ReadOnlyHint=true tool in read-write mode; idempotent POST retries would be skipped")
	}

	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "workflow_create"}); err != nil {
		t.Fatalf("CallTool workflow_create: %v", err)
	}
	if writeTagged.Load() {
		t.Fatal("FromReadTool(ctx) = true on write tool")
	}
}

func TestDestructiveElicitationEndToEnd(t *testing.T) {
	t.Setenv("DT_READ_ONLY", "false")
	t.Setenv("DT_ELICIT_DESTRUCTIVE", "true")

	var destructiveExecs, benignExecs atomic.Int32
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)

	safety.AddTool(s, &mcp.Tool{
		Name: "dt_pl_documents_delete",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(true),
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		destructiveExecs.Add(1)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "deleted"}}}, nil, nil
	})

	safety.AddTool(s, &mcp.Tool{
		Name: "dt_pl_documents_create",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(false),
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		benignExecs.Add(1)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "created"}}}, nil, nil
	})

	var (
		mu         sync.Mutex
		nextResult = &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}
		elicitSeen int
	)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer ss.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "eliciting-client", Version: "1.0"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			mu.Lock()
			defer mu.Unlock()
			elicitSeen++
			if !strings.Contains(req.Params.Message, "dt_pl_documents_delete") {
				t.Errorf("unexpected elicitation message: %q", req.Params.Message)
			}
			return nextResult, nil
		},
	})
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cs.Close()

	// 1. Benign write tool (DestructiveHint: false) does NOT elicit.
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "dt_pl_documents_create"})
	if err != nil || res.IsError {
		t.Fatalf("benign create failed: err=%v isError=%v", err, res != nil && res.IsError)
	}
	if benignExecs.Load() != 1 {
		t.Fatalf("benignExecs = %d, want 1", benignExecs.Load())
	}
	mu.Lock()
	if elicitSeen != 0 {
		t.Fatalf("elicitSeen after benign write = %d, want 0", elicitSeen)
	}
	mu.Unlock()

	// 2. Destructive tool approved (confirm: true) -> executes.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "dt_pl_documents_delete"})
	if err != nil || res.IsError {
		t.Fatalf("approved delete failed: err=%v isError=%v", err, res != nil && res.IsError)
	}
	if destructiveExecs.Load() != 1 {
		t.Fatalf("destructiveExecs = %d, want 1", destructiveExecs.Load())
	}

	// 3. Destructive tool declined via action="decline" -> blocked before handler runs.
	mu.Lock()
	nextResult = &mcp.ElicitResult{Action: "decline"}
	mu.Unlock()
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "dt_pl_documents_delete"})
	if err != nil {
		t.Fatalf("declined delete transport err: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError=true when user declines destructive elicitation")
	}
	if destructiveExecs.Load() != 1 {
		t.Fatalf("destructiveExecs incremented on decline: got %d, want 1", destructiveExecs.Load())
	}

	// 4. Destructive tool accepted with confirm=false -> blocked before handler runs.
	mu.Lock()
	nextResult = &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": false}}
	mu.Unlock()
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "dt_pl_documents_delete"})
	if err != nil {
		t.Fatalf("unconfirmed delete transport err: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError=true when confirm=false")
	}
	if destructiveExecs.Load() != 1 {
		t.Fatalf("destructiveExecs incremented on confirm=false: got %d, want 1", destructiveExecs.Load())
	}

	// 5. DT_ELICIT_DESTRUCTIVE=false bypasses elicitation for unattended automation.
	t.Setenv("DT_ELICIT_DESTRUCTIVE", "false")
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "dt_pl_documents_delete"})
	if err != nil || res.IsError {
		t.Fatalf("opt-out delete failed: err=%v isError=%v", err, res != nil && res.IsError)
	}
	if destructiveExecs.Load() != 2 {
		t.Fatalf("destructiveExecs = %d, want 2", destructiveExecs.Load())
	}
}

func TestDestructiveToolPassesThroughWhenClientLacksElicitation(t *testing.T) {
	t.Setenv("DT_READ_ONLY", "false")
	t.Setenv("DT_ELICIT_DESTRUCTIVE", "true")

	var called atomic.Bool
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	safety.AddTool(s, &mcp.Tool{
		Name: "dt_pl_workflows_delete",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(true),
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		called.Store(true)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "deleted"}}}, nil, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer ss.Close()

	// Client with nil ElicitationHandler does not advertise elicitation capability.
	client := mcp.NewClient(&mcp.Implementation{Name: "headless-client", Version: "1.0"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cs.Close()

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "dt_pl_workflows_delete"})
	if err != nil || res.IsError || !called.Load() {
		t.Fatalf("headless destructive call failed: err=%v isError=%v called=%v", err, res != nil && res.IsError, called.Load())
	}
}

func TestNotifyProgressAndLogToClientRedaction(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, &mcp.ServerOptions{
		HasTools: true,
	})
	safety.AddTool(s, &mcp.Tool{
		Name:        "slow_dql",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		// Verify NotifyProgress works even across context.WithoutCancel (used by DQL flight dedup).
		detached := context.WithoutCancel(ctx)
		safety.NotifyProgress(detached, 1, 5, "polling Grail with Authorization: Bearer dt0s16.SECRET1234567890")
		safety.LogToClient(detached, "warning", "dql", "budget warning for dt0s16.SECRET1234567890")
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	progressCh := make(chan *mcp.ProgressNotificationParams, 2)
	logCh := make(chan *mcp.LoggingMessageParams, 2)

	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer ss.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "observer", Version: "1.0"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
			progressCh <- req.Params
		},
		LoggingMessageHandler: func(_ context.Context, req *mcp.LoggingMessageRequest) {
			logCh <- req.Params
		},
	})
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cs.Close()

	if err := cs.SetLoggingLevel(ctx, &mcp.SetLoggingLevelParams{Level: "info"}); err != nil {
		t.Fatalf("SetLoggingLevel: %v", err)
	}

	params := &mcp.CallToolParams{Name: "slow_dql"}
	params.SetProgressToken("tok-42")
	if _, err := cs.CallTool(ctx, params); err != nil {
		t.Fatalf("CallTool slow_dql: %v", err)
	}

	select {
	case p := <-progressCh:
		if p.ProgressToken != "tok-42" || p.Progress != 1 || p.Total != 5 {
			t.Errorf("unexpected progress params: %+v", p)
		}
		if strings.Contains(p.Message, "SECRET1234567890") {
			t.Errorf("progress message leaked secret: %q", p.Message)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for notifications/progress")
	}

	select {
	case l := <-logCh:
		if l.Logger != "dql" {
			t.Errorf("logger = %q, want dql", l.Logger)
		}
		dataStr, _ := l.Data.(map[string]any)["msg"].(string)
		if strings.Contains(dataStr, "SECRET1234567890") {
			t.Errorf("log message leaked secret: %q", dataStr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for notifications/message")
	}
}
