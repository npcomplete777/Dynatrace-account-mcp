package otel

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/trace"
)

var (
	logMu     sync.Mutex
	logWriter io.Writer = os.Stderr
	logBridge slog.Handler
	loggerVal atomic.Pointer[slog.Logger]
	logLevel  = new(slog.LevelVar)
)

// Logger returns the shared structured logger. It always writes to stderr
// (never stdout, which carries JSON-RPC framing on stdio), honours
// DT_LOG_FORMAT=json|text and DT_DEBUG=true, and scrubs credential-shaped
// strings from messages and attributes.
func Logger() *slog.Logger {
	if l := loggerVal.Load(); l != nil {
		return l
	}
	logMu.Lock()
	defer logMu.Unlock()
	if l := loggerVal.Load(); l == nil {
		rebuildLoggerLocked()
	}
	return loggerVal.Load()
}

// ConfigureProcessLogging installs Logger() as the process-wide slog default
// (which also routes standard log.Printf calls through the redacting handler).
func ConfigureProcessLogging(stderr io.Writer) *slog.Logger {
	setLogWriter(stderr)
	l := Logger()
	slog.SetDefault(l)
	return l
}

func setLogWriter(w io.Writer) {
	if w == nil || w == io.Writer(os.Stdout) {
		w = os.Stderr
	}
	logMu.Lock()
	defer logMu.Unlock()
	logWriter = w
	rebuildLoggerLocked()
}

func attachLogBridge(lp *sdklog.LoggerProvider) {
	logMu.Lock()
	defer logMu.Unlock()
	logBridge = otelslog.NewHandler(scopeName,
		otelslog.WithLoggerProvider(lp),
		otelslog.WithSource(false),
	)
	rebuildLoggerLocked()
	slog.SetDefault(loggerVal.Load())
}

func detachLogBridge() {
	logMu.Lock()
	defer logMu.Unlock()
	if logBridge == nil {
		return
	}
	logBridge = nil
	rebuildLoggerLocked()
	slog.SetDefault(loggerVal.Load())
}

func rebuildLoggerLocked() {
	if envBoolDefault("DT_DEBUG", false) || envBoolDefault("DYNATRACE_DEBUG", false) || envBoolDefault("DT_OTEL_DEBUG", false) {
		logLevel.Set(slog.LevelDebug)
	} else {
		logLevel.Set(slog.LevelInfo)
	}
	opts := &slog.HandlerOptions{Level: logLevel}
	var baseHandler slog.Handler
	if strings.EqualFold(strings.TrimSpace(os.Getenv("DT_LOG_FORMAT")), "json") {
		baseHandler = slog.NewJSONHandler(logWriter, opts)
	} else {
		baseHandler = slog.NewTextHandler(logWriter, opts)
	}
	handlers := []slog.Handler{traceContextHandler{next: baseHandler}}
	if logBridge != nil {
		handlers = append(handlers, logBridge)
	}
	var h slog.Handler = handlers[0]
	if len(handlers) > 1 {
		h = slog.NewMultiHandler(handlers...)
	}
	loggerVal.Store(slog.New(redactingHandler{next: h}))
}

type traceContextHandler struct{ next slog.Handler }

func (h traceContextHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h traceContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r = r.Clone()
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}
	return h.next.Handle(ctx, r)
}

func (h traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceContextHandler{next: h.next.WithAttrs(attrs)}
}

func (h traceContextHandler) WithGroup(name string) slog.Handler {
	return traceContextHandler{next: h.next.WithGroup(name)}
}

type redactingHandler struct{ next slog.Handler }

func (h redactingHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, redactString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = redactAttr(a)
	}
	return redactingHandler{next: h.next.WithAttrs(out)}
}

func (h redactingHandler) WithGroup(name string) slog.Handler {
	return redactingHandler{next: h.next.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, redactString(v.String()))
	case slog.KindGroup:
		src := v.Group()
		out := make([]any, 0, len(src))
		for _, g := range src {
			out = append(out, redactAttr(g))
		}
		return slog.Group(a.Key, out...)
	case slog.KindAny:
		s := v.String()
		if looksSecret(s) {
			return slog.String(a.Key, redactString(s))
		}
		return slog.Attr{Key: a.Key, Value: v}
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}
