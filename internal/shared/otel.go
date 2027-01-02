package shared

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

// RequireTraceEndpoint accepts an empty endpoint or an http(s) URL with a host.
func RequireTraceEndpoint(endpoint string) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("--trace-endpoint / OTEL_EXPORTER_OTLP_ENDPOINT must be an http:// or https:// URL with a host")
	}
	return nil
}

func InitOTEL(ctx context.Context, service string, logger *slog.Logger, endpoint string) (func(context.Context) error, error) {
	if os.Getenv("OTEL_STDOUT") == "1" {
		exp, err := stdouttrace.New(stdouttrace.WithPrettyPrint())
		if err != nil {
			return nil, err
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exp))
		otel.SetTracerProvider(tp)
		logger.Info("otel stdout exporter enabled")
		return tp.Shutdown, nil
	}

	if endpoint == "" {
		logger.Info("otel disabled (set OTEL_EXPORTER_OTLP_ENDPOINT to enable)")
		// no-op provider — no export attempts
		tp := sdktrace.NewTracerProvider()
		otel.SetTracerProvider(tp)
		return tp.Shutdown, nil
	}

	if err := RequireTraceEndpoint(endpoint); err != nil {
		return nil, err
	}
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return nil, err
	}

	opts := []otlptracehttp.Option{otlptracehttp.WithEndpoint(u.Host)}
	if u.Scheme == "http" {
		opts = append(opts, otlptracehttp.WithInsecure())
	}
	if path := strings.TrimSpace(u.Path); path != "" && path != "/" {
		opts = append(opts, otlptracehttp.WithURLPath(path))
	}

	exp, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(service)),
	)
	if err != nil {
		return nil, err
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)

	logger.Info("otel tracer initialized", "endpoint", endpoint)
	return tp.Shutdown, nil
}
