package safety

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"dynatrace-account-mcp/internal/otel"
)

type activeCallKey struct{}

func withActiveCall(ctx context.Context, req *mcp.CallToolRequest) context.Context {
	if req == nil {
		return ctx
	}
	return context.WithValue(ctx, activeCallKey{}, req)
}

// NotifyProgress sends a best-effort MCP notifications/progress event when the
// active CallToolRequest carries a client progressToken. Safe to call from
// background/detached polling contexts created with context.WithoutCancel(ctx).
func NotifyProgress(ctx context.Context, progress, total float64, message string) {
	if ctx == nil {
		return
	}
	req, _ := ctx.Value(activeCallKey{}).(*mcp.CallToolRequest)
	if req == nil || req.Session == nil || req.Params == nil {
		return
	}
	token := req.Params.GetProgressToken()
	if token == nil {
		return
	}
	_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
		ProgressToken: token,
		Progress:      progress,
		Total:         total,
		Message:       otel.Redact(message),
	})
}

// LogToClient forwards a credential-redacted MCP notifications/message log
// event to the connected client session (go-sdk automatically drops messages
// unless the client enabled logging via logging/setLevel).
func LogToClient(ctx context.Context, level mcp.LoggingLevel, loggerName, message string) {
	if ctx == nil {
		return
	}
	req, _ := ctx.Value(activeCallKey{}).(*mcp.CallToolRequest)
	if req == nil || req.Session == nil {
		return
	}
	_ = req.Session.Log(ctx, &mcp.LoggingMessageParams{
		Level:  level,
		Logger: loggerName,
		Data:   map[string]any{"msg": otel.Redact(message)},
	})
}
