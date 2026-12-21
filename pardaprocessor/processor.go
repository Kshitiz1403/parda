package pardaprocessor

import (
	"context"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/redact"
)

const scopeName = "github.com/Kshitiz1403/parda/pardaprocessor"

type pardaProcessor struct {
	redactor *redact.Redactor
	findings metric.Int64Counter
}

func newProcessor(set processor.Settings, cfg *Config) (*pardaProcessor, error) {
	r, err := cfg.redactor()
	if err != nil {
		return nil, err
	}
	findings, err := set.MeterProvider.Meter(scopeName).Int64Counter(
		"otelcol_processor_parda_findings",
		metric.WithDescription("Sensitive values found, by kind, action, attribute key and service."),
		metric.WithUnit("{finding}"),
	)
	if err != nil {
		return nil, err
	}
	return &pardaProcessor{redactor: r, findings: findings}, nil
}

func (p *pardaProcessor) logs(ctx context.Context, ld plog.Logs) (plog.Logs, error) {
	ld.ResourceLogs().RemoveIf(func(rl plog.ResourceLogs) bool {
		w := p.walk(rl.Resource())
		defer w.count(ctx)
		if w.attributes(rl.Resource().Attributes()) {
			return true
		}
		rl.ScopeLogs().RemoveIf(func(sl plog.ScopeLogs) bool {
			if w.attributes(sl.Scope().Attributes()) {
				return true
			}
			sl.LogRecords().RemoveIf(func(lr plog.LogRecord) bool {
				drop := w.attributes(lr.Attributes())
				drop = w.top("body", lr.Body()) || drop
				return w.text("event_name", lr.EventName(), lr.SetEventName) || drop
			})
			return sl.LogRecords().Len() == 0
		})
		return rl.ScopeLogs().Len() == 0
	})
	if ld.ResourceLogs().Len() == 0 {
		return ld, processorhelper.ErrSkipProcessingData
	}
	return ld, nil
}

func (p *pardaProcessor) traces(ctx context.Context, td ptrace.Traces) (ptrace.Traces, error) {
	td.ResourceSpans().RemoveIf(func(rs ptrace.ResourceSpans) bool {
		w := p.walk(rs.Resource())
		defer w.count(ctx)
		if w.attributes(rs.Resource().Attributes()) {
			return true
		}
		rs.ScopeSpans().RemoveIf(func(ss ptrace.ScopeSpans) bool {
			if w.attributes(ss.Scope().Attributes()) {
				return true
			}
			ss.Spans().RemoveIf(w.span)
			return ss.Spans().Len() == 0
		})
		return rs.ScopeSpans().Len() == 0
	})
	if td.ResourceSpans().Len() == 0 {
		return td, processorhelper.ErrSkipProcessingData
	}
	return td, nil
}

// walker redacts the telemetry of one resource and counts what it finds.
type walker struct {
	p      *pardaProcessor
	r      *redact.Redactor
	field  string // the attribute being redacted
	source string // the service
	found  map[finding]int64
}

type finding struct {
	kind   detect.Kind
	action redact.Action
	key    string
}

func (p *pardaProcessor) walk(res pcommon.Resource) *walker {
	w := &walker{p: p}
	if v, ok := res.Attributes().Get("service.name"); ok {
		w.source = p.redactor.Key(v.AsString())
	}
	w.r = p.redactor.WithOnFinding(func(f redact.Finding) {
		if w.found == nil {
			w.found = map[finding]int64{}
		}
		// f.Key can be a path into a nested value, whose names may be data. The
		// attribute itself is what to look for, and keeps the metric small.
		w.found[finding{f.Kind, f.Action, p.redactor.Key(w.field)}]++
	})
	return w
}

func (w *walker) count(ctx context.Context) {
	for f, n := range w.found {
		w.p.findings.Add(ctx, n, metric.WithAttributes(
			attribute.String("kind", string(f.kind)),
			attribute.String("action", f.action.String()),
			attribute.String("key", f.key),
			attribute.String("service", w.source),
		))
	}
}

// The methods below redact in place and return true if the policy drops the
// record.

func (w *walker) span(s ptrace.Span) (drop bool) {
	drop = w.attributes(s.Attributes())
	drop = w.text("span_name", s.Name(), s.SetName) || drop
	drop = w.text("status_message", s.Status().Message(), s.Status().SetMessage) || drop
	for _, e := range s.Events().All() {
		drop = w.attributes(e.Attributes()) || drop
		drop = w.text("event_name", e.Name(), e.SetName) || drop
	}
	for _, l := range s.Links().All() {
		drop = w.attributes(l.Attributes()) || drop
	}
	return drop
}

func (w *walker) text(field, value string, set func(string)) (drop bool) {
	w.field = field
	out, drop := w.r.Attr(field, value)
	if out != value {
		set(out)
	}
	return drop
}

func (w *walker) attributes(m pcommon.Map) (drop bool) {
	for key, v := range m.All() {
		drop = w.top(key, v) || drop
	}
	w.rename(m)
	return drop
}

func (w *walker) top(field string, v pcommon.Value) (drop bool) {
	w.field = field
	return w.value(field, v)
}

func (w *walker) value(key string, v pcommon.Value) (drop bool) {
	action, ruled := w.r.KeyAction(key)
	switch {
	case ruled && action == redact.Keep:
		return false
	case ruled, v.Type() == pcommon.ValueTypeMap && detect.IsCredentialKey(key):
		return w.replace(key, v, v.AsString())
	}
	switch v.Type() {
	case pcommon.ValueTypeStr:
		return w.replace(key, v, v.Str())
	case pcommon.ValueTypeInt, pcommon.ValueTypeDouble:
		return w.number(key, v)
	case pcommon.ValueTypeBytes:
		raw := string(v.Bytes().AsRaw())
		out, drop := w.r.Attr(key, raw)
		if out != raw {
			v.Bytes().FromRaw([]byte(out))
		}
		return drop
	case pcommon.ValueTypeMap:
		for name, child := range v.Map().All() {
			drop = w.value(key+"."+name, child) || drop
		}
		w.rename(v.Map())
	case pcommon.ValueTypeSlice:
		for _, child := range v.Slice().All() {
			drop = w.value(key, child) || drop
		}
	}
	return drop
}

func (w *walker) replace(key string, v pcommon.Value, text string) (drop bool) {
	out, drop := w.r.Attr(key, text)
	if out != text {
		v.SetStr(out)
	}
	return drop
}

func (w *walker) number(key string, v pcommon.Value) (drop bool) {
	var out any
	if v.Type() == pcommon.ValueTypeInt {
		out, drop = w.r.Value(key, v.Int())
	} else {
		out, drop = w.r.Value(key, v.Double())
	}
	if s, ok := out.(string); ok {
		v.SetStr(s)
	}
	return drop
}

// rename redacts the keys of m, which hold data when a map is keyed by, say,
// Aadhaar number.
func (w *walker) rename(m pcommon.Map) {
	var dirty []string
	for key := range m.All() {
		if w.r.Key(key) != key {
			dirty = append(dirty, key)
		}
	}
	for _, key := range dirty {
		v, ok := m.Get(key)
		if !ok {
			continue
		}
		moved := pcommon.NewValueEmpty()
		v.MoveTo(moved)
		m.Remove(key)
		moved.MoveTo(m.PutEmpty(w.r.Key(key)))
	}
}
