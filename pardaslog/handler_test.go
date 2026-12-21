package pardaslog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/slogtest"
	"time"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/redact"
)

const id = "312345678909"

func newRedactor(t testing.TB, p redact.Policy) *redact.Redactor {
	t.Helper()
	r, err := redact.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The wrapper must keep every promise that slog makes about handlers.
func TestSlogConformance(t *testing.T) {
	var buf bytes.Buffer
	h := NewHandler(slog.NewJSONHandler(&buf, nil), newRedactor(t, redact.DefaultPolicy()))
	err := slogtest.TestHandler(h, func() []map[string]any {
		var out []map[string]any
		for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
			var m map[string]any
			if err := json.Unmarshal(line, &m); err != nil {
				t.Fatal(err)
			}
			out = append(out, m)
		}
		return out
	})
	if err != nil {
		t.Error(err)
	}
}

type user struct {
	Name    string
	Aadhaar string
	session string
}

type lazy struct{}

func (lazy) LogValue() slog.Value { return slog.StringValue("aadhaar " + id) }

// Log an Aadhaar number in every way slog allows, through both of its handlers.
func TestNothingGetsThrough(t *testing.T) {
	ways := map[string]func(*slog.Logger){
		"message":        func(l *slog.Logger) { l.Info("kyc failed for " + id) },
		"string":         func(l *slog.Logger) { l.Info("m", "customer", id) },
		"number":         func(l *slog.Logger) { l.Info("m", "aadhaar", int64(312345678909)) },
		"With":           func(l *slog.Logger) { l.With("customer", id).Info("m") },
		"WithGroup":      func(l *slog.Logger) { l.WithGroup("g").Info("m", "customer", id) },
		"group name":     func(l *slog.Logger) { l.WithGroup(id).Info("m", "a", 1) },
		"group":          func(l *slog.Logger) { l.Info("m", slog.Group("g", "customer", id)) },
		"key":            func(l *slog.Logger) { l.Info("m", id, "x") },
		"error":          func(l *slog.Logger) { l.Info("m", "err", errors.New("bad aadhaar "+id)) },
		"struct":         func(l *slog.Logger) { l.Info("m", "user", user{Aadhaar: id}) },
		"struct pointer": func(l *slog.Logger) { l.Info("m", "user", &user{Aadhaar: id}) },
		"unexported":     func(l *slog.Logger) { l.Info("m", "user", user{session: "aadhaar " + id}) },
		"map":            func(l *slog.Logger) { l.Info("m", "user", map[string]any{"aadhaar": 312345678909}) },
		"bytes":          func(l *slog.Logger) { l.Info("m", "body", []byte(`{"aadhaar":"`+id+`"}`)) },
		"LogValuer":      func(l *slog.Logger) { l.Info("m", "x", lazy{}) },
		"headers":        func(l *slog.Logger) { l.Info("m", "h", http.Header{"Cookie": {"s=" + id}}) },
		"bare header":    func(l *slog.Logger) { l.Info("m", "authorization", "Basic "+id) },
	}
	r := newRedactor(t, redact.DefaultPolicy())
	for name, log := range ways {
		for format, newHandler := range map[string]func(io.Writer) slog.Handler{
			"json": func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
			"text": func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
		} {
			t.Run(name+"/"+format, func(t *testing.T) {
				var buf bytes.Buffer
				log(slog.New(NewHandler(newHandler(&buf), r)))
				// JSONHandler writes byte slices in base64.
				if s := buf.String(); s == "" || strings.Contains(s, id) || strings.Contains(s, "MzEyMzQ1Njc4OTA5") {
					t.Errorf("leaked or lost: %s", s)
				}
			})
		}
	}
}

func TestOutput(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}), newRedactor(t, redact.Policy{
		Kinds: map[detect.Kind]redact.Action{detect.Aadhaar: redact.Mask},
		Keys:  map[string]redact.Action{"request.otp": redact.Redact, "debug": redact.Keep, "card": redact.Redact},
	})))
	l.With("rrn", "634512345673").WithGroup("request").Info("aadhaar "+id,
		"otp", 4821, "took", 2*time.Millisecond, "ok", true, "n", 5,
		slog.Group("debug", "id", id), slog.Group("card", "expiry", "12/30"))
	want := `{"level":"INFO","msg":"aadhaar XXXXXXXX8909","rrn":"634512345673","request":{` +
		`"otp":"[REDACTED:field]","took":2000000,"ok":true,"n":5,"debug":{"id":"312345678909"},"card":"[REDACTED:field]"}}`
	if got := strings.TrimSpace(buf.String()); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestDrop(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(slog.NewTextHandler(&buf, nil),
		newRedactor(t, redact.Policy{Kinds: map[detect.Kind]redact.Action{detect.Aadhaar: redact.Drop}})))
	l.Info("aadhaar " + id)
	l.Info("m", "a", 1, "aadhaar", id)
	l.Info("m", slog.Group("g", "aadhaar", id))
	l.With("aadhaar", id).Info("m")
	if buf.Len() > 0 {
		t.Errorf("not dropped: %s", buf.String())
	}
	if l.Info("kept"); !strings.Contains(buf.String(), "kept") {
		t.Error("dropped a clean record")
	}
}

func BenchmarkHandler(b *testing.B) {
	log := func(h slog.Handler) func(*testing.B) {
		return func(b *testing.B) {
			rec := slog.NewRecord(time.Now(), slog.LevelInfo, "payment settled", 0)
			rec.AddAttrs(slog.String("order_id", "ORD-83920174"), slog.String("rrn", "634512345673"),
				slog.Int("amount", 129900), slog.String("status", "ok"))
			b.ReportAllocs()
			for b.Loop() {
				h.Handle(context.Background(), rec)
			}
		}
	}
	plain := slog.NewJSONHandler(io.Discard, nil)
	b.Run("plain", log(plain))
	b.Run("parda", log(NewHandler(plain, newRedactor(b, redact.DefaultPolicy()))))
}
