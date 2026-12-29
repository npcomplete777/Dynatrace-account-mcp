package otel

import (
	"context"
	"io"
	"net/http"
	"sync"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

// RequestInfo carries the bounded URL template, API family, and retry attempt
// for one outgoing HTTP call.
type RequestInfo struct {
	Template string
	Family   string
	Attempt  int
}

type requestInfoKey struct{}

// WithRequestInfo attaches request metadata for the transport to read.
func WithRequestInfo(ctx context.Context, ri RequestInfo) context.Context {
	if !Enabled() {
		return ctx
	}
	return context.WithValue(ctx, requestInfoKey{}, ri)
}

func requestInfoFrom(r *http.Request) RequestInfo {
	if ri, ok := r.Context().Value(requestInfoKey{}).(RequestInfo); ok && ri.Template != "" {
		return ri
	}
	tmpl, family := Template(r.Method, r.URL.Path)
	return RequestInfo{Template: tmpl, Family: family}
}

// WrapTransport instruments an outgoing HTTP transport dynamically: because
// telemetry may be initialised before or after a client is constructed, the
// wrapper checks Enabled() on each RoundTrip and falls through with a single
// atomic load when telemetry is disabled.
func WrapTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &dynamicOTelTransport{
		base: base,
		instrumented: otelhttp.NewTransport(&attrRoundTripper{next: base},
			otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
				return r.Method + " " + requestInfoFrom(r).Template
			}),
			otelhttp.WithMetricAttributesFn(func(r *http.Request) []attribute.KeyValue {
				ri := requestInfoFrom(r)
				cfg := active.Load().cfg
				return []attribute.KeyValue{
					semconv.URLTemplate(ri.Template),
					attribute.String("dt.api.family", ri.Family),
					attribute.String("dt.mcp.server", cfg.ServerKind),
					attribute.String("dt.mcp.transport", cfg.Transport),
				}
			}),
		),
	}
}

type dynamicOTelTransport struct {
	base         http.RoundTripper
	instrumented http.RoundTripper
}

func (d *dynamicOTelTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !Enabled() {
		return d.base.RoundTrip(r)
	}
	return d.instrumented.RoundTrip(r)
}

type attrRoundTripper struct{ next http.RoundTripper }

func (a *attrRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	span := trace.SpanFromContext(r.Context())
	ri := requestInfoFrom(r)
	attrs := []attribute.KeyValue{
		semconv.URLTemplate(ri.Template),
		attribute.String("dt.api.family", ri.Family),
	}
	if ri.Attempt > 0 {
		attrs = append(attrs, semconv.HTTPRequestResendCount(ri.Attempt))
	}
	span.SetAttributes(attrs...)

	resp, err := a.next.RoundTrip(r)
	if err != nil || resp == nil {
		return resp, err
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" &&
		(resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
		span.SetAttributes(attribute.String("dt.http.retry_after", ra))
	}
	if resp.Body != nil && resp.Body != http.NoBody {
		resp.Body = &countingBody{
			ReadCloser: resp.Body,
			done: func(n int64) {
				span.SetAttributes(semconv.HTTPResponseBodySize(int(n)))
			},
		}
	}
	return resp, nil
}

type countingBody struct {
	io.ReadCloser
	n    int64
	once sync.Once
	done func(int64)
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n += int64(n)
	if err != nil {
		c.finish()
	}
	return n, err
}

func (c *countingBody) Close() error {
	c.finish()
	return c.ReadCloser.Close()
}

func (c *countingBody) finish() {
	c.once.Do(func() {
		if c.done != nil {
			c.done(c.n)
		}
	})
}

// RecordHTTPOutcome records response size, client body-cap truncation, retry
// count, and total transport failure for one logical API call.
func RecordHTTPOutcome(ctx context.Context, ri RequestInfo, status, respBytes int, truncated bool, retries int) {
	in := insts()
	if in == nil {
		return
	}
	tmpl := ri.Template
	if tmpl == "" {
		tmpl = "unknown"
	}
	base := []attribute.KeyValue{
		semconv.URLTemplate(tmpl),
		attribute.String("dt.api.family", ri.Family),
	}
	in.httpRespSize.Record(ctx, int64(respBytes), in.attrs(base...))
	if truncated {
		in.httpTruncated.Add(ctx, 1, in.attrs(base...))
	}
	if retries > 0 {
		in.httpRetry.Add(ctx, 1, in.attrs(append(base,
			semconv.HTTPResponseStatusCode(status),
			attribute.Int("dt.http.attempts", retries+1))...))
	}
	if status == 0 {
		in.httpFailure.Add(ctx, 1, in.attrs(base...))
	}
}

// RecordReadOnlyBlocked counts a request refused by DT_READ_ONLY enforcement.
func RecordReadOnlyBlocked(ctx context.Context, method, template string) {
	in := insts()
	if in == nil {
		return
	}
	if template == "" {
		template = "unknown"
	}
	in.httpBlocked.Add(ctx, 1, in.attrs(
		attribute.String("http.request.method", method),
		semconv.URLTemplate(template),
	))
}

// RecordCircuitBreakerTrip counts a transition of the outbound Dynatrace
// circuit breaker into the OPEN state.
func RecordCircuitBreakerTrip(ctx context.Context) {
	in := insts()
	if in == nil {
		return
	}
	in.httpCircuitTrip.Add(ctx, 1, in.attrs())
}
