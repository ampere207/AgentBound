package main

import (
	"context"
	"net/http"
	"os"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

func observePolicy(ctx context.Context, d time.Duration, effect string) {
	if effect == "" {
		effect = "error"
	}
	attr := attribute.String("decision", effect)
	trace.SpanFromContext(ctx).AddEvent("policy", trace.WithAttributes(attr, attribute.Int64("latency_us", d.Microseconds())))
	h, _ := otel.Meter("agentbound").Float64Histogram("agentbound.policy.duration", metric.WithUnit("s"))
	h.Record(ctx, d.Seconds(), metric.WithAttributes(attr))
}

type responseStatus struct {
	http.ResponseWriter
	status int
}

func (w *responseStatus) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *responseStatus) WriteHeader(code int)        { w.status = code; w.ResponseWriter.WriteHeader(code) }

func telemetry(next http.Handler) (http.Handler, error) {
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" {
		return next, nil
	}
	ctx := context.Background()
	tr, e := otlptracehttp.New(ctx)
	if e != nil {
		return nil, e
	}
	me, e := otlpmetrichttp.New(ctx)
	if e != nil {
		return nil, e
	}
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithBatcher(tr)))
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewPeriodicReader(me))))
	h, e := otel.Meter("agentbound").Float64Histogram("agentbound.request.duration", metric.WithUnit("s"))
	if e != nil {
		return nil, e
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := r.URL.Path
		switch route {
		case "/v1/invoke", "/readyz", "/mcp":
		default:
			route = "other"
		}
		start := time.Now()
		ctx, span := otel.Tracer("agentbound").Start(r.Context(), route)
		defer span.End()
		res := &responseStatus{w, 200}
		next.ServeHTTP(res, r.WithContext(ctx))
		attrs := []attribute.KeyValue{attribute.String("route", route), attribute.Int("status", res.status)}
		span.SetAttributes(attrs...)
		h.Record(ctx, time.Since(start).Seconds(), metric.WithAttributes(attrs...))
	}), nil
}

func dependency(name string, check func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- check(ctx) }()
		var err error
		select {
		case err = <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		h, e := otel.Meter("agentbound").Float64Histogram("agentbound.dependency.duration", metric.WithUnit("s"))
		if e == nil {
			h.Record(ctx, time.Since(start).Seconds(), metric.WithAttributes(attribute.String("dependency", name), attribute.Bool("ready", err == nil)))
		}
		return err
	}
}
