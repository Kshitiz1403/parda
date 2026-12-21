// Package pardaprocessor is an OpenTelemetry Collector processor that redacts
// Indian PII and secrets in logs and traces.
package pardaprocessor

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/redact"
)

const stability = component.StabilityLevelAlpha

// NewFactory returns the factory for the processor, named "parda" in
// Collector configuration.
func NewFactory() processor.Factory {
	return processor.NewFactory(
		component.MustNewType("parda"),
		createDefaultConfig,
		processor.WithLogs(createLogs, stability),
		processor.WithTraces(createTraces, stability),
	)
}

func createDefaultConfig() component.Config {
	return &Config{
		Actions:       redact.DefaultPolicy().Kinds,
		MinConfidence: detect.Medium,
	}
}

var mutates = processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true})

func createLogs(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	p, err := newProcessor(set, cfg.(*Config))
	if err != nil {
		return nil, err
	}
	return processorhelper.NewLogs(ctx, set, cfg, next, p.logs, mutates)
}

func createTraces(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Traces) (processor.Traces, error) {
	p, err := newProcessor(set, cfg.(*Config))
	if err != nil {
		return nil, err
	}
	return processorhelper.NewTraces(ctx, set, cfg, next, p.traces, mutates)
}
