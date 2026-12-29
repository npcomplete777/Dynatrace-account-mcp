package otel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"dynatrace-account-mcp/internal/toolname"
)

const (
	outcomeOK       = "ok"
	outcomeToolErr  = "tool_error"
	outcomeProtoErr = "protocol_error"
	outcomeCancel   = "cancelled"
)

var toolRegistry sync.Map // map[string]bool

// RegisterTool records a tool's read-only annotation so the middleware can
// attribute calls without re-reading the tool list.
func RegisterTool(name string, readOnly bool) {
	if name == "" {
		return
	}
	toolRegistry.Store(name, readOnly)
}

func toolIsReadOnly(name string) bool {
	v, ok := toolRegistry.Load(name)
	if !ok {
		return false
	}
	ro, _ := v.(bool)
	return ro
}

type toolNameKey struct{}

func toolNameFromContext(ctx context.Context) string {
	s, _ := ctx.Value(toolNameKey{}).(string)
	return s
}

// Middleware returns the receiving middleware that instruments MCP requests.
func Middleware() mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			p := active.Load()
			if p.inst == nil {
				return next(ctx, method, req)
			}
			if method != "tools/call" {
				p.inst.rpcCount.Add(ctx, 1, p.inst.attrs(attribute.String("mcp.method.name", method)))
				return next(ctx, method, req)
			}
			return traceToolCall(ctx, p, next, method, req)
		}
	}
}

func traceToolCall(ctx context.Context, p *providers, next mcp.MethodHandler, method string, req mcp.Request) (mcp.Result, error) {
	in := p.inst

	var wire string
	var argBytes int
	if params, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok && params != nil {
		wire = params.Name
		argBytes = len(params.Arguments)
	}
	base := toolname.Base(wire)
	readOnly := toolIsReadOnly(wire)

	spanAttrs := []attribute.KeyValue{
		attribute.String("mcp.method.name", method),
		attribute.String("mcp.tool.name", base),
		attribute.Bool("dt.mcp.read_only", readOnly),
		attribute.Int("dt.mcp.input.size", argBytes),
	}
	if wire != base {
		spanAttrs = append(spanAttrs, attribute.String("dt.mcp.tool.wire_name", wire))
	}
	if sess := req.GetSession(); sess != nil {
		if id := sess.ID(); id != "" {
			spanAttrs = append(spanAttrs, attribute.String("mcp.session.id", id))
		}
	}

	ctx = context.WithValue(ctx, toolNameKey{}, base)
	ctx, span := p.tracer.Start(ctx, "mcp.tool/"+base,
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(spanAttrs...))

	activeAttrs := in.attrs(attribute.String("mcp.tool.name", base))
	in.opActive.Add(ctx, 1, activeAttrs)
	start := time.Now()

	res, err := next(ctx, method, req)

	elapsed := time.Since(start).Seconds()
	in.opActive.Add(ctx, -1, activeAttrs)

	// Automatically detect formatter-level output truncation via CallToolResult.Meta.
	if ctr, ok := res.(*mcp.CallToolResult); ok && ctr != nil && ctr.Meta != nil {
		if trunc, _ := ctr.Meta["dt.truncated"].(bool); trunc {
			MarkResultTruncated(ctx, "formatter_cap")
		}
	}

	outcome, errType, outBytes := classify(ctx, res, err)
	span.SetAttributes(
		attribute.String("dt.mcp.outcome", outcome),
		attribute.Int("dt.mcp.output.size", outBytes),
	)
	if outcome != outcomeOK {
		span.SetAttributes(attribute.String("error.type", errType))
		span.SetStatus(codes.Error, errType)
	}
	span.End()

	measure := in.attrs(
		attribute.String("mcp.tool.name", base),
		attribute.Bool("dt.mcp.read_only", readOnly),
		attribute.String("dt.mcp.outcome", outcome),
		attribute.String("error.type", errType),
	)
	in.opDuration.Record(ctx, elapsed, measure)
	in.opCount.Add(ctx, 1, measure)
	sizeAttrs := in.attrs(attribute.String("mcp.tool.name", base))
	in.opInput.Record(ctx, int64(argBytes), sizeAttrs)
	in.opOutput.Record(ctx, int64(outBytes), sizeAttrs)
	return res, err
}

func classify(ctx context.Context, res mcp.Result, err error) (outcome, errType string, outBytes int) {
	ctr, _ := res.(*mcp.CallToolResult)
	outBytes = resultSize(ctr)

	switch {
	case err != nil:
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return outcomeCancel, "cancelled", outBytes
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return outcomeProtoErr, "timeout", outBytes
		}
		return outcomeProtoErr, "protocol_error", outBytes
	case ctr != nil && ctr.IsError:
		return outcomeToolErr, toolErrorType(ctr), outBytes
	default:
		return outcomeOK, "", outBytes
	}
}

func resultSize(res *mcp.CallToolResult) int {
	if res == nil {
		return 0
	}
	n := 0
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			n += len(t.Text)
		}
	}
	if res.StructuredContent != nil {
		if b, err := json.Marshal(res.StructuredContent); err == nil {
			n += len(b)
		}
	}
	return n
}

func toolErrorType(res *mcp.CallToolResult) string {
	text := ""
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			text = t.Text
			break
		}
	}
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		text = text[:i]
	}
	switch {
	case strings.Contains(text, "DT_READ_ONLY"):
		return "read_only_blocked"
	case strings.HasPrefix(text, "Budget exceeded"), strings.HasPrefix(text, "Global Grail budget exceeded"):
		return "budget_exceeded"
	case strings.Contains(text, "context deadline exceeded"), strings.Contains(text, "Timeout"):
		return "timeout"
	case strings.HasPrefix(text, "API error "):
		return httpErrorClass(text)
	default:
		return outcomeToolErr
	}
}

func httpErrorClass(text string) string {
	const prefix = "API error "
	rest := text[len(prefix):]
	if len(rest) < 3 {
		return outcomeToolErr
	}
	code := rest[:3]
	for _, c := range code {
		if c < '0' || c > '9' {
			return outcomeToolErr
		}
	}
	return "http_" + code
}

// MarkResultTruncated records that a tool result was cut short by an output cap.
func MarkResultTruncated(ctx context.Context, by string) {
	in := insts()
	if in == nil {
		return
	}
	tool := toolNameFromContext(ctx)
	in.truncated.Add(ctx, 1, in.attrs(
		attribute.String("mcp.tool.name", tool),
		attribute.String("dt.mcp.truncated_by", by),
	))
	trace.SpanFromContext(ctx).SetAttributes(attribute.Bool("dt.mcp.output.truncated", true))
}
