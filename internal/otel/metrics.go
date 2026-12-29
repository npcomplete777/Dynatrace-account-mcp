package otel

import (
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

var latencyBoundaries = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 90, 120, 180}
var sizeBoundaries = []float64{256, 1024, 4096, 16384, 65536, 80000, 262144, 1048576, 4194304, 10485760}

func deltaPreferred(ik sdkmetric.InstrumentKind) metricdata.Temporality {
	switch ik {
	case sdkmetric.InstrumentKindCounter,
		sdkmetric.InstrumentKindObservableCounter,
		sdkmetric.InstrumentKindHistogram:
		return metricdata.DeltaTemporality
	default:
		return metricdata.CumulativeTemporality
	}
}

func explicitBuckets(ik sdkmetric.InstrumentKind) sdkmetric.Aggregation {
	if ik == sdkmetric.InstrumentKindHistogram {
		return sdkmetric.AggregationExplicitBucketHistogram{Boundaries: latencyBoundaries}
	}
	return sdkmetric.DefaultAggregationSelector(ik)
}

var httpClientAllowedKeys = attribute.NewAllowKeysFilter(
	"http.request.method",
	"server.address",
	"http.response.status_code",
	"error.type",
	"url.template",
	"dt.api.family",
	"dt.mcp.server",
	"dt.mcp.transport",
)

func views() []sdkmetric.View {
	return []sdkmetric.View{httpClientView}
}

func httpClientView(i sdkmetric.Instrument) (sdkmetric.Stream, bool) {
	if !strings.HasPrefix(i.Name, "http.client.") {
		return sdkmetric.Stream{}, false
	}
	s := sdkmetric.Stream{
		Name:            i.Name,
		Description:     i.Description,
		Unit:            i.Unit,
		AttributeFilter: httpClientAllowedKeys,
	}
	switch {
	case strings.HasSuffix(i.Name, ".duration"):
		s.Aggregation = sdkmetric.AggregationExplicitBucketHistogram{Boundaries: latencyBoundaries}
	case strings.HasSuffix(i.Name, ".size"):
		s.Aggregation = sdkmetric.AggregationExplicitBucketHistogram{Boundaries: sizeBoundaries}
	}
	return s, true
}

type instruments struct {
	base []attribute.KeyValue

	opDuration metric.Float64Histogram
	opCount    metric.Int64Counter
	opActive   metric.Int64UpDownCounter
	opInput    metric.Int64Histogram
	opOutput   metric.Int64Histogram
	rpcCount   metric.Int64Counter
	truncated  metric.Int64Counter

	httpRespSize    metric.Int64Histogram
	httpTruncated   metric.Int64Counter
	httpRetry       metric.Int64Counter
	httpBlocked     metric.Int64Counter
	httpFailure     metric.Int64Counter
	httpCircuitTrip metric.Int64Counter
}

func newInstruments(m metric.Meter, cfg Config) (*instruments, error) {
	base := []attribute.KeyValue{
		attribute.String("dt.mcp.server", cfg.ServerKind),
		attribute.String("dt.mcp.transport", cfg.Transport),
	}
	in := &instruments{base: base}
	var err error
	fail := func(e error) bool {
		if e != nil && err == nil {
			err = e
		}
		return err != nil
	}

	in.opDuration, _ = m.Float64Histogram("mcp.server.operation.duration",
		metric.WithUnit("s"),
		metric.WithDescription("Duration of one MCP tools/call, measured in the server middleware."),
		metric.WithExplicitBucketBoundaries(latencyBoundaries...))
	in.opCount, _ = m.Int64Counter("mcp.server.operation.count",
		metric.WithUnit("{call}"),
		metric.WithDescription("MCP tool calls by tool, outcome and error type."))
	in.opActive, _ = m.Int64UpDownCounter("mcp.server.operation.active",
		metric.WithUnit("{call}"),
		metric.WithDescription("MCP tool calls currently executing."))
	in.opInput, _ = m.Int64Histogram("mcp.server.operation.input.size",
		metric.WithUnit("By"),
		metric.WithDescription("Size of the raw JSON arguments of a tool call."),
		metric.WithExplicitBucketBoundaries(sizeBoundaries...))
	in.opOutput, _ = m.Int64Histogram("mcp.server.operation.output.size",
		metric.WithUnit("By"),
		metric.WithDescription("Size of the text content returned by a tool call."),
		metric.WithExplicitBucketBoundaries(sizeBoundaries...))
	in.rpcCount, _ = m.Int64Counter("dt.mcp.rpc.count",
		metric.WithUnit("{request}"),
		metric.WithDescription("MCP requests other than tools/call, by method."))
	in.truncated, _ = m.Int64Counter("dt.mcp.result.truncated",
		metric.WithUnit("{result}"),
		metric.WithDescription("Tool results cut short by an output cap."))

	in.httpRespSize, _ = m.Int64Histogram("dt.http.client.response.size",
		metric.WithUnit("By"),
		metric.WithDescription("Size of a Dynatrace API response body, by URL template."),
		metric.WithExplicitBucketBoundaries(sizeBoundaries...))
	in.httpTruncated, _ = m.Int64Counter("dt.http.client.response.truncated",
		metric.WithUnit("{response}"),
		metric.WithDescription("Dynatrace API responses that hit the client body cap."))
	in.httpRetry, _ = m.Int64Counter("dt.http.client.retry",
		metric.WithUnit("{retry}"),
		metric.WithDescription("Retried Dynatrace API attempts, by template and last status."))
	in.httpBlocked, _ = m.Int64Counter("dt.http.client.readonly_blocked",
		metric.WithUnit("{request}"),
		metric.WithDescription("Requests refused by read-only enforcement."))
	in.httpFailure, _ = m.Int64Counter("dt.http.client.failure",
		metric.WithUnit("{request}"),
		metric.WithDescription("Dynatrace API attempts that produced no HTTP response."))
	in.httpCircuitTrip, _ = m.Int64Counter("dt.http.client.circuit_breaker.trips",
		metric.WithUnit("{trip}"),
		metric.WithDescription("Upstream Dynatrace circuit breaker transitions to OPEN."))

	_ = fail
	return in, nil
}

func (in *instruments) attrs(extra ...attribute.KeyValue) metric.MeasurementOption {
	all := make([]attribute.KeyValue, 0, len(in.base)+len(extra))
	all = append(all, in.base...)
	all = append(all, extra...)
	return metric.WithAttributes(all...)
}

func insts() *instruments { return active.Load().inst }
