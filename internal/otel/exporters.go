package otel

import (
	"context"
	"os"
	"time"

	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const (
	batchTimeout    = 1 * time.Second
	exportTimeout   = 3 * time.Second
	exporterTimeout = 5 * time.Second
	metricInterval  = 15 * time.Second
	metricTimeout   = 5 * time.Second
	retryWindow     = 10 * time.Second
)

func newTracerProvider(ctx context.Context, m exportMode, res *resource.Resource) (*sdktrace.TracerProvider, error) {
	var opts []otlptracehttp.Option
	if m.name == "dynatrace" {
		opts = append(opts,
			otlptracehttp.WithEndpointURL(m.base+"/v1/traces"),
			otlptracehttp.WithHeaders(m.headers),
			otlptracehttp.WithTimeout(exporterTimeout),
			otlptracehttp.WithCompression(otlptracehttp.GzipCompression),
			otlptracehttp.WithRetry(otlptracehttp.RetryConfig{
				Enabled:         true,
				InitialInterval: 500 * time.Millisecond,
				MaxInterval:     2 * time.Second,
				MaxElapsedTime:  retryWindow,
			}),
		)
	}
	exp, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithBatcher(redactingExporter{next: exp},
			sdktrace.WithBatchTimeout(batchTimeout),
			sdktrace.WithExportTimeout(exportTimeout),
			sdktrace.WithMaxQueueSize(4096),
			sdktrace.WithMaxExportBatchSize(512),
		),
	), nil
}

func newMeterProvider(ctx context.Context, m exportMode, res *resource.Resource) (*sdkmetric.MeterProvider, error) {
	opts := []otlpmetrichttp.Option{
		otlpmetrichttp.WithTemporalitySelector(deltaPreferred),
		otlpmetrichttp.WithAggregationSelector(explicitBuckets),
	}
	if m.name == "dynatrace" {
		opts = append(opts,
			otlpmetrichttp.WithEndpointURL(m.base+"/v1/metrics"),
			otlpmetrichttp.WithHeaders(m.headers),
			otlpmetrichttp.WithTimeout(exporterTimeout),
			otlpmetrichttp.WithCompression(otlpmetrichttp.GzipCompression),
			otlpmetrichttp.WithRetry(otlpmetrichttp.RetryConfig{
				Enabled:         true,
				InitialInterval: 500 * time.Millisecond,
				MaxInterval:     2 * time.Second,
				MaxElapsedTime:  retryWindow,
			}),
		)
	}
	exp, err := otlpmetrichttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}

	readerOpts := []sdkmetric.PeriodicReaderOption{sdkmetric.WithTimeout(metricTimeout)}
	if os.Getenv("OTEL_METRIC_EXPORT_INTERVAL") == "" {
		readerOpts = append(readerOpts, sdkmetric.WithInterval(metricInterval))
	}
	return sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp, readerOpts...)),
		sdkmetric.WithView(views()...),
		sdkmetric.WithCardinalityLimit(2000),
	), nil
}

func newLoggerProvider(ctx context.Context, m exportMode, res *resource.Resource) (*sdklog.LoggerProvider, error) {
	var opts []otlploghttp.Option
	if m.name == "dynatrace" {
		opts = append(opts,
			otlploghttp.WithEndpointURL(m.base+"/v1/logs"),
			otlploghttp.WithHeaders(m.headers),
			otlploghttp.WithTimeout(exporterTimeout),
			otlploghttp.WithCompression(otlploghttp.GzipCompression),
			otlploghttp.WithRetry(otlploghttp.RetryConfig{
				Enabled:         true,
				InitialInterval: 500 * time.Millisecond,
				MaxInterval:     2 * time.Second,
				MaxElapsedTime:  retryWindow,
			}),
		)
	}
	exp, err := otlploghttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(sdklog.NewBatchProcessor(exp,
			sdklog.WithExportInterval(batchTimeout),
			sdklog.WithExportTimeout(exportTimeout),
		)),
		sdklog.WithAttributeValueLengthLimit(maxAttrValueLen),
	), nil
}

func propagator(m exportMode) propagation.TextMapPropagator {
	if m.propagate {
		return propagation.TraceContext{}
	}
	return propagation.NewCompositeTextMapPropagator()
}
