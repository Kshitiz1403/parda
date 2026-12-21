package redact

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/synth"
)

var hashKey = []byte("0123456789abcdef0123456789abcdef")

func mustNew(t testing.TB, p Policy) *Redactor {
	t.Helper()
	r, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDefaultPolicy(t *testing.T) {
	r := mustNew(t, DefaultPolicy())
	for in, want := range map[string]string{
		"nothing here":                            "nothing here",
		"":                                        "",
		"aadhaar 3123 4567 8909 ok":               "aadhaar XXXX XXXX 8909 ok",
		"card 4111-1111-1111-1111":                "card XXXX-XXXX-XXXX-1111",
		"pan ABCPD1234Z":                          "pan XXXXXX234Z",
		"?aadhaar=3123%204567%208909&x=1":         "?aadhaar=XXXX XXXX 8909&x=1",
		"rrn 634512345673":                        "rrn 634512345673", // labelled as something else
		`{"authorization":"Bearer abc","n":1}`:    `{"authorization":"[REDACTED:auth_header]","n":1}`,
		"3123 4567 8909 and card 378282246310005": "XXXX XXXX 8909 and card XXXXXXXXXXX0005",
	} {
		if got := r.String(in); got != want {
			t.Errorf("String(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestZeroPolicyRedactsEverything(t *testing.T) {
	r := mustNew(t, Policy{})
	if got, want := r.String("3123 4567 8909"), "[REDACTED:aadhaar]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestMinConfidence(t *testing.T) {
	gap := strings.Repeat(". ", 30) // too far for "aadhaar" to vouch for the number before it
	text := "rrn 634512345673" + gap + "312345678909" + gap + "aadhaar 312345678909"
	for c, want := range map[detect.Confidence]int{detect.Low: 3, detect.Medium: 2, detect.High: 1} {
		r := mustNew(t, Policy{MinConfidence: c})
		if got := strings.Count(r.String(text), "[REDACTED:aadhaar]"); got != want {
			t.Errorf("%v: redacted %d values, want %d", c, got, want)
		}
	}
}

func TestHash(t *testing.T) {
	policy := Policy{
		Kinds:   map[detect.Kind]Action{detect.Aadhaar: Hash, detect.PAN: Hash},
		HashKey: hashKey,
	}
	r := mustNew(t, policy)
	a := r.String("312345678909")
	if len(a) != len("[HMAC:aadhaar:]")+32 || !strings.HasPrefix(a, "[HMAC:aadhaar:") {
		t.Fatalf("unexpected hash %q", a)
	}
	for _, same := range []string{"3123 4567 8909", "3123-4567-8909", "3123%204567%208909"} {
		if got := r.String(same); got != a {
			t.Errorf("%q hashes to %q, want %q", same, got, a)
		}
	}
	if r.String("pan ABCPD1234Z") != r.String("pan abcpd1234z") {
		t.Error("the case of a PAN changes its hash")
	}
	if r.String("399876543211") == a {
		t.Error("two Aadhaar numbers have the same hash")
	}
	policy.HashKey = []byte("another key that is 32 bytes long")
	if mustNew(t, policy).String("312345678909") == a {
		t.Error("the key doesn't change the hash")
	}
}

func TestKeys(t *testing.T) {
	r := mustNew(t, Policy{
		Kinds: map[detect.Kind]Action{detect.APIKey: Drop},
		Keys: map[string]Action{
			"otp": Redact, "Phone": Mask, "user.name": Hash, "ref": Keep, "secret": Drop,
		},
		HashKey: hashKey,
	})
	for _, c := range []struct {
		key, value, want string
		drop             bool
	}{
		{"otp", "4821", "[REDACTED:field]", false},
		{"login.OTP", "4821", "[REDACTED:field]", false},
		{"phone", "+91 98765 43210", "+XX XXXXX X3210", false},
		{"phone", "12345", "XXXXX", false}, // too short to show any of it
		{"ref", "312345678909", "312345678909", false},
		{"otp_sent", "4821", "4821", false},
		{"otp", "", "", false},
		{"secret", "x", "[REDACTED:field]", true},
		{"note", "AKIA" + "IOSFODNN7EXAMPLE", "[REDACTED:api_key]", true},
	} {
		got, drop := r.Attr(c.key, c.value)
		if got != c.want || drop != c.drop {
			t.Errorf("Attr(%q, %q) = %q, %v; want %q, %v", c.key, c.value, got, drop, c.want, c.drop)
		}
	}
	if got, _ := r.Attr("user.name", "Asha"); !strings.HasPrefix(got, "[HMAC:field:") {
		t.Errorf("got %q", got)
	}
}

func TestNewRejectsBadPolicies(t *testing.T) {
	for name, p := range map[string]Policy{
		"misspelt kind":       {Kinds: map[detect.Kind]Action{"adhaar": Mask}},
		"unknown action":      {Kinds: map[detect.Kind]Action{detect.PAN: 99}},
		"unknown key action":  {Keys: map[string]Action{"otp": 99}},
		"unknown confidence":  {MinConfidence: 9},
		"hash without key":    {Kinds: map[detect.Kind]Action{detect.PAN: Hash}},
		"hash with short key": {Keys: map[string]Action{"otp": Hash}, HashKey: []byte("short")},
	} {
		if _, err := New(p); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestFindings(t *testing.T) {
	var got []Finding
	r := mustNew(t, Policy{
		Kinds:     map[detect.Kind]Action{detect.Aadhaar: Mask, detect.PAN: Keep},
		Keys:      map[string]Action{"otp": Redact},
		OnFinding: func(f Finding) { got = append(got, f) },
	})
	if out, _ := r.Attr("note", "ABCPD1234Z rrn 634512345673"); out != "ABCPD1234Z rrn 634512345673" {
		t.Errorf("Keep changed the value: %q", out)
	}
	r.Attr("otp", "4821")
	r.Attr("limits.312345678909", "aadhaar 312345678909")
	want := []Finding{
		{detect.PAN, Keep, detect.Medium, "note"},
		{Field, Redact, detect.High, "otp"},
		{detect.Aadhaar, Mask, detect.High, "limits.XXXXXXXX8909"}, // the key held a value too
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestFailsClosed(t *testing.T) {
	var kinds []detect.Kind
	r := mustNew(t, Policy{OnFinding: func(f Finding) { kinds = append(kinds, f.Kind) }})
	if got, _ := r.Value("x", badJSON{}); got != "[REDACTED:error]" {
		t.Errorf("got %q", got)
	}
	if !slices.Equal(kinds, []detect.Kind{Failed}) {
		t.Errorf("reported %v", kinds)
	}

	r = mustNew(t, Policy{OnFinding: func(Finding) { panic("bug in the callback") }})
	if got := r.String("aadhaar 312345678909"); got != "[REDACTED:error]" {
		t.Errorf("got %q", got)
	}
}

type customer struct {
	Name    string `json:"name"`
	Aadhaar int64  `json:"aadhaar"`
	token   string
}

type badJSON struct{ Note string }

func (badJSON) MarshalJSON() ([]byte, error) { panic("bug") }

func TestValue(t *testing.T) {
	const id = "312345678909"
	jsonOf := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	r := mustNew(t, Policy{
		Kinds: map[detect.Kind]Action{detect.Aadhaar: Mask},
		Keys:  map[string]Action{"otp": Redact, "raw": Keep},
	})
	for _, c := range []struct {
		name, key string
		in        any
		want      string // as JSON
	}{
		{"number", "aadhaar", int64(312345678909), `"XXXXXXXX8909"`},
		{"unsigned number", "aadhaar", uint64(312345678909), `"XXXXXXXX8909"`},
		{"float", "aadhaar", float64(312345678909), `"XXXXXXXX8909"`},
		{"int", "aadhaar", 312345678909, `"XXXXXXXX8909"`},
		{"bytes", "body", []byte("aadhaar " + id), `"aadhaar XXXXXXXX8909"`},
		{"raw JSON", "body", json.RawMessage(`{"aadhaar":` + id + `,"n":1}`), `{"aadhaar":"XXXXXXXX8909","n":1}`},
		{"error", "err", fmt.Errorf("lookup: %w", errors.New("no aadhaar "+id)), `"lookup: no aadhaar XXXXXXXX8909"`},
		{"struct", "c", customer{Name: "A", Aadhaar: 312345678909}, `{"aadhaar":"XXXXXXXX8909","name":"A"}`},
		{"pointer", "c", &customer{Name: "A", Aadhaar: 312345678909}, `{"aadhaar":"XXXXXXXX8909","name":"A"}`},
		{"unexported field", "c", customer{token: "Bearer abcdef0123456789"}, `"{Name: Aadhaar:0 token:Bearer [REDACTED:auth_header]}"`},
		{"headers", "headers", http.Header{"Authorization": {"Bearer x"}, "Accept": {"a"}}, `{"Accept":["a"],"Authorization":["[REDACTED:auth_header]"]}`},
		{"map keys", "m", map[string]int{id: 1}, `{"XXXXXXXX8909":1}`},
		{"parsed cookies", "headers", map[string]any{"cookie": map[string]string{"sid": "x"}}, `{"cookie":"[REDACTED:auth_header]"}`},
		{"nested key rule", "login", map[string]any{"user": map[string]any{"otp": 4821}}, `{"user":{"otp":"[REDACTED:field]"}}`},
		{"key rule on a struct", "otp", customer{Name: "A"}, `"[REDACTED:field]"`},
		{"key rule on a bool", "otp", true, `"[REDACTED:field]"`},
		{"panic in MarshalJSON", "x", badJSON{}, `"[REDACTED:error]"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, _ := r.Value(c.key, c.in)
			if jsonOf(got) != c.want {
				t.Errorf("got %s, want %s", jsonOf(got), c.want)
			}
		})
	}

	// Values with nothing to redact keep their type.
	for _, v := range []any{nil, true, 5, int64(5), 1.5, "x", []byte("x"), errors.New("x"), customer{Name: "A"}, []int{1}, make(chan int)} {
		if got, drop := r.Value("k", v); drop || !reflect.DeepEqual(got, v) {
			t.Errorf("Value(%#v) = %#v, %v", v, got, drop)
		}
	}
	if got, _ := r.Value("raw", customer{Aadhaar: 312345678909}); got != any(customer{Aadhaar: 312345678909}) {
		t.Errorf("Keep changed the value: %v", got)
	}
}

func TestAttrs(t *testing.T) {
	r := mustNew(t, Policy{Keys: map[string]Action{"secret": Drop}})
	attrs := map[string]any{"n": 1, "aadhaar": "312345678909", "312345678909": "x"}
	if r.Attrs(attrs) {
		t.Error("nothing asked for a drop")
	}
	want := map[string]any{"n": 1, "aadhaar": "[REDACTED:aadhaar]", "[REDACTED:aadhaar]": "x"}
	if !reflect.DeepEqual(attrs, want) {
		t.Errorf("got %v", attrs)
	}
	if !r.Attrs(map[string]any{"secret": "x"}) {
		t.Error("want a drop")
	}
}

// Telemetry can pass through Parda in the service and again in the collector.
// The second pass must not change what the first one wrote.
func TestSecondPassChangesNothing(t *testing.T) {
	g := synth.New(1)
	for _, a := range []Action{Redact, Mask, Hash} {
		p := Policy{Kinds: map[detect.Kind]Action{}, Keys: map[string]Action{"otp": a}, HashKey: hashKey}
		for _, k := range detect.Kinds() {
			p.Kinds[k] = a
		}
		r := mustNew(t, p)
		for range 2000 {
			for key, value := range map[string]string{
				"body": fmt.Sprintf(`{"aadhaar":"%s","pan":"%s","card":"%s"} Authorization: Bearer %s`,
					synth.Group(g.Aadhaar(), " "), g.PAN(), g.Card(), g.Token(24)),
				"msg":           "jwt " + g.JWT() + " key " + g.AWSKeyID(),
				"authorization": "Bearer " + g.Token(24),
				"otp":           g.Digits(6),
			} {
				once, _ := r.Attr(key, value)
				if twice, _ := r.Attr(key, once); twice != once {
					t.Fatalf("%v %s: %q became %q", a, key, once, twice)
				}
			}
		}
	}
}

// FuzzRedact checks that no value planted in arbitrary text survives.
func FuzzRedact(f *testing.F) {
	for _, s := range []string{"", "1234 5678 ", "order_id=", `{\"a\":\"`, "[REDACTED:", "[HMAC:pan:", "%", "Cookie: ", "otp=", `{"phone":"`} {
		f.Add(uint64(1), "k", s, s)
	}
	mixed := Policy{MinConfidence: detect.Low, HashKey: hashKey, Kinds: map[detect.Kind]Action{
		detect.Aadhaar: Mask, detect.Card: Hash, detect.PAN: Mask,
	}}
	withKeys := Policy{MinConfidence: detect.Low, Keys: map[string]Action{"otp": Redact, "a": Redact, "phone": Mask}}
	redactors := []*Redactor{mustNew(f, Policy{MinConfidence: detect.Low}), mustNew(f, mixed), mustNew(f, withKeys)}
	f.Fuzz(func(t *testing.T, seed uint64, key, before, after string) {
		g := synth.New(seed)
		for _, value := range []string{g.Aadhaar(), synth.Group(g.Aadhaar(), "-"), synth.Group(g.Card(), " "), g.PAN(), g.JWT(), g.AWSKeyID()} {
			for _, r := range redactors {
				out, _ := r.Attr(key, before+"\n"+value+"\n"+after)
				if strings.Contains(out, value) && !strings.Contains(before+after, value) {
					t.Fatalf("%q survived in %q", value, out)
				}
			}
		}
	})
}

// Nearly all telemetry is clean, so checking it must not allocate.
func TestCleanTextDoesNotAllocate(t *testing.T) {
	r := mustNew(t, DefaultPolicy())
	if n := testing.AllocsPerRun(100, func() {
		r.Attr("order.note", `{"order_id":"634512345675","status":"ok","amount":129900,"at":1767225600000}`)
	}); n > 0 {
		t.Errorf("%v allocations", n)
	}
}

func TestActionText(t *testing.T) {
	for a := Redact; a <= Keep; a++ {
		text, _ := a.MarshalText()
		var got Action
		if err := got.UnmarshalText(text); err != nil || got != a {
			t.Errorf("%s came back as %v, %v", text, got, err)
		}
	}
	var a Action
	if a.UnmarshalText([]byte("maks")) == nil {
		t.Error("a misspelt action was accepted")
	}
}

func TestWithOnFinding(t *testing.T) {
	var first, second int
	r := mustNew(t, Policy{OnFinding: func(Finding) { first++ }})
	r2 := r.WithOnFinding(func(Finding) { second++ })
	r2.String("312345678909")
	if first != 0 || second != 1 {
		t.Errorf("reported %d to the original and %d to the copy, want 0 and 1", first, second)
	}
	if r.String("312345678909"); first != 1 {
		t.Error("the original stopped reporting")
	}
}

func TestKeysInsideText(t *testing.T) {
	var got []string
	r := mustNew(t, Policy{
		Kinds: map[detect.Kind]Action{detect.Aadhaar: Mask, detect.PAN: Mask},
		Keys:  map[string]Action{"otp": Redact, "phone": Mask, "ref": Keep, "aadhaar": Redact, "secret": Drop},
		OnFinding: func(f Finding) {
			got = append(got, string(f.Kind)+" "+f.Key)
		},
	})
	for _, c := range []struct {
		in, want string
		drop     bool
	}{
		{`{"otp":"482113","phone":"9876543210"}`, `{"otp":"[REDACTED:field]","phone":"XXXXXX3210"}`, false},
		{`{\"otp\":482113,\"pan\":\"ABCPD1234Z\"}`, `{\"otp\":[REDACTED:field],\"pan\":\"XXXXXX234Z\"}`, false},
		{"login otp=482113 user=5", "login otp=[REDACTED:field] user=5", false},
		{`{"aadhaar":"3123 4567 8909"}`, `{"aadhaar":"[REDACTED:field]"}`, false}, // the key rule wins
		{`{"ref":"312345678909","customer":"312345678909"}`, `{"ref":"312345678909","customer":"XXXXXXXX8909"}`, false},
		{`{"ref":{"id":"312345678909"}}`, `{"ref":{"id":"312345678909"}}`, false},
		{"secret=x", "secret=[REDACTED:field]", true},
	} {
		once, drop := r.Attr("body", c.in)
		if once != c.want || drop != c.drop {
			t.Errorf("%s\n got %s, %v\nwant %s, %v", c.in, once, drop, c.want, c.drop)
		}
		if twice, _ := r.Attr("body", once); twice != once {
			t.Errorf("a second pass turned %s into %s", once, twice)
		}
	}
	if len(got) == 0 || got[0] != "field body.otp" {
		t.Errorf("reported %q", got)
	}
}
