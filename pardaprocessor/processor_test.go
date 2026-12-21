package pardaprocessor

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processortest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/redact"
)

const id = "312345678909" // passes the Aadhaar check

// fill puts the ID into m in every form an attribute can have.
func fill(m pcommon.Map) {
	m.PutStr("customer", id)
	m.PutInt("aadhaar", 312345678909)
	m.PutDouble("aadhaar.double", 312345678909)
	m.PutEmptyBytes("payload").FromRaw([]byte("aadhaar " + id))
	m.PutStr(id, "as a key")
	m.PutStr("http.request.header.authorization", id)
	m.PutEmptySlice("http.request.header.cookie").AppendEmpty().SetStr("sid=" + id)
	m.PutEmptyMap("cookie").PutStr("sid", "x"+id)
	nested := m.PutEmptyMap("request")
	nested.PutStr("customer", id)
	nested.PutEmptyMap("limits").PutInt(id, 1)
	list := nested.PutEmptySlice("customers")
	list.AppendEmpty().SetStr(id)
	list.AppendEmpty().SetEmptyMap().PutStr("customer", id)
}

func leakyLogs() plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	fill(rl.Resource().Attributes())
	rl.Resource().Attributes().PutStr("service.name", "kyc-"+id)
	sl := rl.ScopeLogs().AppendEmpty()
	fill(sl.Scope().Attributes())
	lr := sl.LogRecords().AppendEmpty()
	fill(lr.Attributes())
	lr.Body().SetStr("no match for " + id)
	lr.SetEventName("kyc " + id)
	fill(sl.LogRecords().AppendEmpty().Body().SetEmptyMap())
	return ld
}

func leakyTraces() ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	fill(rs.Resource().Attributes())
	ss := rs.ScopeSpans().AppendEmpty()
	fill(ss.Scope().Attributes())
	s := ss.Spans().AppendEmpty()
	fill(s.Attributes())
	s.SetName("GET /customers/" + id)
	s.Status().SetMessage("no match for " + id)
	e := s.Events().AppendEmpty()
	fill(e.Attributes())
	e.SetName("lookup " + id)
	fill(s.Links().AppendEmpty().Attributes())
	return td
}

func newLogs(t testing.TB, set processor.Settings, cfg *Config, next *consumertest.LogsSink) processor.Logs {
	t.Helper()
	p, err := NewFactory().CreateLogs(context.Background(), set, cfg, next)
	if err != nil {
		t.Fatal(err)
	}
	start(t, p)
	return p
}

func newTraces(t testing.TB, set processor.Settings, cfg *Config, next *consumertest.TracesSink) processor.Traces {
	t.Helper()
	p, err := NewFactory().CreateTraces(context.Background(), set, cfg, next)
	if err != nil {
		t.Fatal(err)
	}
	start(t, p)
	return p
}

func start(t testing.TB, p component.Component) {
	t.Helper()
	if err := p.Start(context.Background(), componenttest.NewNopHost()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
}

func settings() processor.Settings { return processortest.NewNopSettings(NewFactory().Type()) }

func config() *Config { return createDefaultConfig().(*Config) }

func logsJSON(t testing.TB, ld plog.Logs) string {
	t.Helper()
	b, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func tracesJSON(t testing.TB, td ptrace.Traces) string {
	t.Helper()
	b, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func checkNoLeak(t *testing.T, before, after string) {
	t.Helper()
	// JSON writes bytes in base64, which has three alignments.
	forms := []string{id, "3.12345678909e+11"}
	for i := range 3 {
		s := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + id))
		forms = append(forms, s[4:12])
	}
	if !strings.Contains(before, id) {
		t.Fatal("nothing was planted")
	}
	for _, f := range forms {
		if i := strings.Index(after, f); i >= 0 {
			t.Errorf("%q got through: ...%s...", f, after[max(0, i-80):min(len(after), i+40)])
		}
	}
}

func TestNothingGetsThrough(t *testing.T) {
	for name, action := range map[string]redact.Action{"mask": redact.Mask, "redact": redact.Redact, "hash": redact.Hash} {
		t.Run(name, func(t *testing.T) {
			cfg := config()
			cfg.HashKey = "0123456789abcdef0123456789abcdef"
			for _, k := range detect.Kinds() {
				cfg.Actions[k] = action
			}
			logs, traces := new(consumertest.LogsSink), new(consumertest.TracesSink)
			if err := newLogs(t, settings(), cfg, logs).ConsumeLogs(context.Background(), leakyLogs()); err != nil {
				t.Fatal(err)
			}
			if err := newTraces(t, settings(), cfg, traces).ConsumeTraces(context.Background(), leakyTraces()); err != nil {
				t.Fatal(err)
			}
			checkNoLeak(t, logsJSON(t, leakyLogs()), logsJSON(t, logs.AllLogs()[0]))
			checkNoLeak(t, tracesJSON(t, leakyTraces()), tracesJSON(t, traces.AllTraces()[0]))
		})
	}
}

func TestOutput(t *testing.T) {
	cfg := config()
	cfg.Keys = map[string]redact.Action{"otp": redact.Redact, "raw": redact.Keep}
	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr("kyc failed for aadhaar 3123 4567 8909")
	a := lr.Attributes()
	a.PutStr("upi.rrn", "634512345673")
	a.PutInt("aadhaar", 312345678909)
	a.PutInt("amount", 129900)
	a.PutInt("otp", 4821)
	a.PutEmptyMap("raw").PutStr("aadhaar", id)
	a.PutEmptyBytes("payload").FromRaw([]byte("aadhaar " + id))
	a.PutEmptySlice("http.request.header.authorization").AppendEmpty().SetStr("Bearer x")

	sink := new(consumertest.LogsSink)
	if err := newLogs(t, settings(), cfg, sink).ConsumeLogs(context.Background(), ld); err != nil {
		t.Fatal(err)
	}
	got := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	if got.Body().Str() != "kyc failed for aadhaar XXXX XXXX 8909" {
		t.Errorf("body is %q", got.Body().Str())
	}
	want := pcommon.NewMap()
	want.PutStr("upi.rrn", "634512345673") // labelled as something else
	want.PutStr("aadhaar", "XXXXXXXX8909")
	want.PutInt("amount", 129900)
	want.PutStr("otp", "[REDACTED:field]")
	want.PutEmptyMap("raw").PutStr("aadhaar", id)
	want.PutEmptyBytes("payload").FromRaw([]byte("aadhaar XXXXXXXX8909"))
	want.PutEmptySlice("http.request.header.authorization").AppendEmpty().SetStr("[REDACTED:auth_header]")
	if !got.Attributes().Equal(want) {
		t.Errorf("got  %v\nwant %v", got.Attributes().AsRaw(), want.AsRaw())
	}
}

func cleanLogs(records int) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "payments")
	sl := rl.ScopeLogs().AppendEmpty()
	for range records {
		lr := sl.LogRecords().AppendEmpty()
		lr.Body().SetStr("UPI txn 634512345675 settled in 84ms for merchant 8812")
		a := lr.Attributes()
		a.PutStr("order_id", "ORD-83920174")
		a.PutStr("http.route", "/v1/payments/{id}")
		a.PutInt("amount", 129900)
		a.PutInt("at", 1767225600000)
		a.PutBool("ok", true)
		a.PutDouble("score", 0.312345678909)
		a.PutEmptyMap("m").PutEmptySlice("s").AppendEmpty().SetStr("x")
		a.PutEmpty("nothing")
	}
	return ld
}

func TestCleanTelemetryIsUntouched(t *testing.T) {
	sink := new(consumertest.LogsSink)
	if err := newLogs(t, settings(), config(), sink).ConsumeLogs(context.Background(), cleanLogs(3)); err != nil {
		t.Fatal(err)
	}
	if got, want := logsJSON(t, sink.AllLogs()[0]), logsJSON(t, cleanLogs(3)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestDrop(t *testing.T) {
	cfg := config()
	cfg.Actions[detect.Aadhaar] = redact.Drop

	ld := cleanLogs(2)
	ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().AppendEmpty().Body().SetStr("aadhaar " + id)
	leakyLogs().ResourceLogs().At(0).CopyTo(ld.ResourceLogs().AppendEmpty()) // the resource itself leaks
	logs := new(consumertest.LogsSink)
	p := newLogs(t, settings(), cfg, logs)
	if err := p.ConsumeLogs(context.Background(), ld); err != nil {
		t.Fatal(err)
	}
	if got := logs.AllLogs()[0]; got.LogRecordCount() != 2 || got.ResourceLogs().Len() != 1 {
		t.Errorf("%d records in %d resources are left, want 2 in 1", got.LogRecordCount(), got.ResourceLogs().Len())
	}
	if err := p.ConsumeLogs(context.Background(), leakyLogs()); err != nil || len(logs.AllLogs()) != 1 {
		t.Errorf("an empty batch was passed on, or failed with %v", err)
	}

	traces := new(consumertest.TracesSink)
	td := ptrace.NewTraces()
	spans := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans()
	spans.AppendEmpty().SetName("kept")
	spans.AppendEmpty().Events().AppendEmpty().Attributes().PutStr("aadhaar", id)
	if err := newTraces(t, settings(), cfg, traces).ConsumeTraces(context.Background(), td); err != nil {
		t.Fatal(err)
	}
	if traces.SpanCount() != 1 {
		t.Errorf("%d spans are left, want 1", traces.SpanCount())
	}
}

func TestFindingsMetric(t *testing.T) {
	tel := componenttest.NewTelemetry()
	defer tel.Shutdown(context.Background())
	set := settings()
	set.TelemetrySettings = tel.NewTelemetrySettings()

	ld := cleanLogs(1)
	records := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	for range 2 {
		body := records.AppendEmpty().Body().SetEmptyMap()
		body.PutStr("aadhaar", id)
		body.PutStr("nested."+id, "PAN ABCPD1234Z")
	}
	records.AppendEmpty().Attributes().PutStr("limit."+id, "PAN ABCPD1234Z")
	if err := newLogs(t, set, config(), new(consumertest.LogsSink)).ConsumeLogs(context.Background(), ld); err != nil {
		t.Fatal(err)
	}

	m, err := tel.GetMetric("otelcol_processor_parda_findings")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, p := range m.Data.(metricdata.Sum[int64]).DataPoints {
		got[p.Attributes.Encoded(attribute.DefaultEncoder())] = p.Value
	}
	want := map[string]int64{
		"action=mask,key=body,kind=aadhaar,service=payments":           2,
		"action=mask,key=body,kind=pan,service=payments":               2,
		"action=mask,key=limit.XXXXXXXX8909,kind=pan,service=payments": 1,
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s is %d, want %d", k, got[k], n)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
}

// The Collector calls a processor from many goroutines. Run with -race.
func TestConcurrentUse(t *testing.T) {
	logs := new(consumertest.LogsSink)
	p := newLogs(t, settings(), config(), logs)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if err := p.ConsumeLogs(context.Background(), leakyLogs()); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	all := logs.AllLogs()
	if want := logsJSON(t, all[0]); slices.ContainsFunc(all, func(ld plog.Logs) bool { return logsJSON(t, ld) != want }) {
		t.Error("the same input gave different output")
	}
}

func BenchmarkLogs(b *testing.B) {
	b.Run("default", func(b *testing.B) { benchmarkLogs(b, config()) })
	cfg := config()
	cfg.Keys = map[string]redact.Action{"password": redact.Redact, "otp": redact.Redact}
	b.Run("with keys", func(b *testing.B) { benchmarkLogs(b, cfg) })
}

func benchmarkLogs(b *testing.B, cfg *Config) {
	const records = 1000
	p, err := newProcessor(settings(), cfg)
	if err != nil {
		b.Fatal(err)
	}
	size := (&plog.ProtoMarshaler{}).LogsSize(cleanLogs(records))
	b.SetBytes(int64(size))
	b.ReportAllocs()
	ld := cleanLogs(records)
	for b.Loop() {
		if _, err := p.logs(context.Background(), ld); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*records), "ns/record")
}
