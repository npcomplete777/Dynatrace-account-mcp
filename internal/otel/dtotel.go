// Package otel is the optional OpenTelemetry layer for the Dynatrace Platform
// MCP server. It owns three things and nothing else: the SDK providers, a
// receiving [mcp.Middleware] that turns every MCP request into one span plus a
// bounded set of metrics, and an [http.RoundTripper] wrapper that turns every
// outgoing Dynatrace API attempt into one CLIENT span.
//
// Three rules shape the whole package:
//
//  1. Stdout is the JSON-RPC wire. Nothing here ever writes to stdout; every
//     log line goes to Config.Stderr (os.Stderr by default).
//  2. Telemetry is optional and free when off. With no OTLP destination
//     configured, [Init] installs no providers, starts no goroutines, opens no
//     sockets, and returns a shutdown that returns immediately; [Middleware]
//     and [WrapTransport] then hand back the uninstrumented handler and
//     transport, so the only residual cost is one atomic load per call.
//  3. No secrets and no unbounded attributes. Tokens, headers, request and
//     response bodies, DQL text and raw URLs never become attributes; URL
//     paths are reduced to templates by [Template], and a redacting span
//     exporter scrubs what the SDK adds on its own (notably url.full).
package otel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

// scopeName is the instrumentation scope reported for every span, metric and
// log record this package emits.
const scopeName = "dynatrace-account-mcp/internal/otel"

// flushTimeout bounds the whole shutdown sequence. A stdio server may live for
// seconds, and an MCP host that has closed stdin will not wait long, so the
// flush must be short and must never be able to hang.
const flushTimeout = 3 * time.Second

// Config describes the process being instrumented. Every field is optional
// except ServiceName; sensible defaults are filled in by Init.
type Config struct {
	// ServiceName becomes service.name, e.g. "dynatrace-platform-mcp".
	ServiceName string
	// ServiceVersion becomes service.version, e.g. version.Short().
	ServiceVersion string
	// ServerKind becomes dt.mcp.server: "platform".
	ServerKind string
	// Transport becomes dt.mcp.transport: "stdio" or "http".
	Transport string
	// Stderr receives the startup line and every log line. It defaults to
	// os.Stderr and must never be os.Stdout: stdout carries JSON-RPC framing.
	Stderr io.Writer
}

func (c *Config) normalise() {
	if c.ServiceName == "" {
		c.ServiceName = "dynatrace-account-mcp"
	}
	if c.ServiceVersion == "" {
		c.ServiceVersion = "dev"
	}
	if c.ServerKind == "" {
		c.ServerKind = "account"
	}
	if c.Transport == "" {
		c.Transport = "stdio"
	}
	if c.Stderr == nil || c.Stderr == io.Writer(os.Stdout) {
		c.Stderr = os.Stderr
	}
}

// providers is the atomically swappable set of live instrumentation. It is
// never nil: before Init and after Shutdown it holds no-op implementations, so
// call sites never need a nil check.
type providers struct {
	tracer trace.Tracer
	meter  metric.Meter
	inst   *instruments // nil when telemetry is disabled
	cfg    Config
}

type telemetry struct {
	shutdownFns []func(context.Context) error
	once        sync.Once
}

var (
	initMu  sync.Mutex
	current *telemetry

	active      atomic.Pointer[providers]
	enabledFlag atomic.Bool
)

func init() {
	active.Store(noopProviders(Config{ServiceName: "dynatrace-account-mcp", ServerKind: "account", Transport: "stdio", Stderr: os.Stderr}))
}

func noopProviders(cfg Config) *providers {
	return &providers{
		tracer: tracenoop.NewTracerProvider().Tracer(scopeName),
		meter:  metricnoop.NewMeterProvider().Meter(scopeName),
		cfg:    cfg,
	}
}

// Enabled reports whether telemetry is exporting.
func Enabled() bool { return enabledFlag.Load() }

// Tracer returns the tracer for this package's scope.
func Tracer() trace.Tracer { return active.Load().tracer }

// Meter returns the meter for this package's scope.
func Meter() metric.Meter { return active.Load().meter }

var (
	processIDOnce sync.Once
	processID     string
)

// SessionID returns a process-scoped random id.
func SessionID() string {
	processIDOnce.Do(func() {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			processID = fmt.Sprintf("%x", time.Now().UnixNano())
			return
		}
		processID = hex.EncodeToString(b[:])
	})
	return processID
}

func noopShutdown(context.Context) error { return nil }

// Init resolves the export destination from the environment and, when one is
// configured, installs the tracer, meter and logger providers. It never dials
// the network and never blocks on it: exporters connect lazily on the first
// export.
func Init(ctx context.Context, cfg Config) (func(context.Context) error, error) {
	initMu.Lock()
	defer initMu.Unlock()

	cfg.normalise()
	setLogWriter(cfg.Stderr)

	mode, err := resolveMode()
	if err != nil {
		active.Store(noopProviders(cfg))
		enabledFlag.Store(false)
		logStartup(cfg, mode, err)
		return noopShutdown, err
	}
	if !mode.enabled {
		active.Store(noopProviders(cfg))
		enabledFlag.Store(false)
		logStartup(cfg, mode, nil)
		return noopShutdown, nil
	}

	res, resErr := buildResource(ctx, cfg)

	t := &telemetry{}
	p := &providers{cfg: cfg}

	if mode.traces {
		tp, err := newTracerProvider(ctx, mode, res)
		if err != nil {
			return failInit(cfg, mode, t, fmt.Errorf("otel traces: %w", err))
		}
		otel.SetTracerProvider(tp)
		otel.SetTextMapPropagator(propagator(mode))
		p.tracer = tp.Tracer(scopeName, trace.WithInstrumentationVersion(cfg.ServiceVersion))
		t.shutdownFns = append(t.shutdownFns, tp.Shutdown)
	}
	if mode.metrics {
		mp, err := newMeterProvider(ctx, mode, res)
		if err != nil {
			return failInit(cfg, mode, t, fmt.Errorf("otel metrics: %w", err))
		}
		otel.SetMeterProvider(mp)
		p.meter = mp.Meter(scopeName, metric.WithInstrumentationVersion(cfg.ServiceVersion))
		t.shutdownFns = append(t.shutdownFns, mp.Shutdown)
		if mode.runtimeMetrics {
			if err := runtime.Start(runtime.WithMeterProvider(mp)); err != nil {
				Logger().Warn("otel: runtime metrics unavailable", "err", err)
			}
		}
	}
	if p.tracer == nil {
		p.tracer = tracenoop.NewTracerProvider().Tracer(scopeName)
	}
	if p.meter == nil {
		p.meter = metricnoop.NewMeterProvider().Meter(scopeName)
	}

	inst, err := newInstruments(p.meter, cfg)
	if err != nil {
		return failInit(cfg, mode, t, fmt.Errorf("otel instruments: %w", err))
	}
	p.inst = inst

	if mode.logs {
		lp, err := newLoggerProvider(ctx, mode, res)
		if err != nil {
			return failInit(cfg, mode, t, fmt.Errorf("otel logs: %w", err))
		}
		t.shutdownFns = append(t.shutdownFns, lp.Shutdown)
		attachLogBridge(lp)
	}

	installErrorHandler()
	active.Store(p)
	enabledFlag.Store(true)
	current = t

	logStartup(cfg, mode, nil)
	if resErr != nil {
		Logger().Debug("otel: partial resource", "err", resErr)
	}
	return t.shutdown, nil
}

func failInit(cfg Config, mode exportMode, t *telemetry, err error) (func(context.Context) error, error) {
	sctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = t.shutdown(sctx)
	otel.SetTracerProvider(tracenoop.NewTracerProvider())
	otel.SetMeterProvider(metricnoop.NewMeterProvider())
	active.Store(noopProviders(cfg))
	enabledFlag.Store(false)
	logStartup(cfg, exportMode{}, err)
	return noopShutdown, err
}

func (t *telemetry) shutdown(ctx context.Context) error {
	var err error
	t.once.Do(func() {
		if ctx == nil {
			ctx = context.Background()
		}
		budget := flushTimeout
		if dl, ok := ctx.Deadline(); ok {
			if remaining := time.Until(dl); remaining > 0 && remaining < budget {
				budget = remaining
			}
		}
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
		defer cancel()

		var errs []error
		for _, fn := range t.shutdownFns {
			errs = append(errs, fn(sctx))
		}

		initMu.Lock()
		otel.SetTracerProvider(tracenoop.NewTracerProvider())
		otel.SetMeterProvider(metricnoop.NewMeterProvider())
		cfg := active.Load().cfg
		active.Store(noopProviders(cfg))
		enabledFlag.Store(false)
		detachLogBridge()
		if current == t {
			current = nil
		}
		initMu.Unlock()

		err = errors.Join(errs...)
	})
	return err
}

func buildResource(ctx context.Context, cfg Config) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{
		semconv.ServiceName(cfg.ServiceName),
		semconv.ServiceVersion(cfg.ServiceVersion),
		semconv.ServiceInstanceID(SessionID()),
		attribute.String("deployment.environment.name", envOr("DT_OTEL_ENVIRONMENT", "dev")),
		attribute.String("dt.mcp.server", cfg.ServerKind),
		attribute.String("dt.mcp.transport", cfg.Transport),
	}
	if rev := vcsRevision(); rev != "" {
		attrs = append(attrs, attribute.String("vcs.ref.head.revision", rev))
	}
	res, err := resource.New(ctx,
		resource.WithFromEnv(),
		resource.WithTelemetrySDK(),
		resource.WithHost(),
		resource.WithOS(),
		resource.WithProcessPID(),
		resource.WithProcessExecutableName(),
		resource.WithProcessRuntimeName(),
		resource.WithProcessRuntimeVersion(),
		resource.WithAttributes(attrs...),
	)
	if res == nil {
		res = resource.Default()
	}
	return res, err
}

func vcsRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}

var errorHandlerOnce sync.Once

func installErrorHandler() {
	errorHandlerOnce.Do(func() {
		var mu sync.Mutex
		var last time.Time
		var suppressed int
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
			mu.Lock()
			n := suppressed
			if time.Since(last) < 10*time.Second {
				suppressed++
				mu.Unlock()
				return
			}
			last = time.Now()
			suppressed = 0
			mu.Unlock()
			if n > 0 {
				Logger().Warn("otel: export error", "err", redactString(err.Error()), "suppressed", n)
				return
			}
			Logger().Warn("otel: export error", "err", redactString(err.Error()))
		}))
	})
}

// Shutdown flushes and stops any providers installed by Init.
func Shutdown(ctx context.Context) error {
	initMu.Lock()
	t := current
	initMu.Unlock()
	if t == nil {
		return nil
	}
	return t.shutdown(ctx)
}
