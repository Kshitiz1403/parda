package detect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kshitiz1403/parda/synth"
)

const (
	aadhaar = "312345678909" // Presidio's test value
	rrn     = "634512345673" // passes the Aadhaar check, see TestTestValues
	visa    = "4111111111111111"
	jwtText = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)

type testCase struct {
	name, key, text string
	want            []string // "kind/confidence matched text"
}

func check(t *testing.T, cases []testCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, m := range FindAttr(c.key, c.text) {
				got = append(got, fmt.Sprintf("%s/%s %s", m.Kind, m.Confidence, c.text[m.Start:m.End]))
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("FindAttr(%q, %q)\n got %q\nwant %q", c.key, c.text, got, c.want)
			}
		})
	}
}

func TestTestValues(t *testing.T) {
	if got := Find(rrn); len(got) != 1 {
		t.Fatalf("rrn must pass the Aadhaar check to be a useful look-alike, got %v", got)
	}
}

func TestAadhaar(t *testing.T) {
	check(t, []testCase{
		{"bare", "", aadhaar, []string{"aadhaar/medium " + aadhaar}},
		{"spaces", "", "3123 4567 8909", []string{"aadhaar/medium 3123 4567 8909"}},
		{"hyphens", "", "3998-7654-3211", []string{"aadhaar/medium 3998-7654-3211"}},
		{"colons", "", "3123:4567:8909", []string{"aadhaar/medium 3123:4567:8909"}},
		{"no-break spaces", "", "3123\u00a04567\u00a08909", []string{"aadhaar/medium 3123\u00a04567\u00a08909"}},
		{"in a sentence", "", "My Aadhaar number is 400123456787 with a lot of text beyond it", []string{"aadhaar/high 400123456787"}},
		{"named after", "", "3123 4567 8909 is my aadhaar", []string{"aadhaar/high 3123 4567 8909"}},
		{"Hindi label", "", "आधार संख्या 3123 4567 8909", []string{"aadhaar/high 3123 4567 8909"}},
		{"attribute key", "customer.aadhaarNumber", aadhaar, []string{"aadhaar/high " + aadhaar}},
		{"lower-case key", "aadhaarno", aadhaar, []string{"aadhaar/high " + aadhaar}},
		{"JSON", "", `{"aadhaar":"3123 4567 8909"}`, []string{"aadhaar/high 3123 4567 8909"}},
		{"JSON number", "", `{"aadhaar":312345678909}`, []string{"aadhaar/high " + aadhaar}},
		{"escaped JSON", "", `body="{\"aadhaar_no\":\"312345678909\"}"`, []string{"aadhaar/high " + aadhaar}},
		{"XML", "", `<Aadhaar>312345678909</Aadhaar>`, []string{"aadhaar/high " + aadhaar}},
		{"after an escaped newline", "", `failed\n312345678909`, []string{"aadhaar/medium " + aadhaar}},
		{"URL", "http.url", "/kyc?aadhaar=3123%204567%208909&x=1", []string{"aadhaar/high 3123%204567%208909"}},
		{"URL with plus", "", "/kyc?aadhaar=3123+4567+8909", []string{"aadhaar/high 3123+4567+8909"}},
		{"after an encoded space", "", "q=for%20312345678909", []string{"aadhaar/medium " + aadhaar}},
		{"after an encoded equals", "", "aadhaar%3D312345678909", []string{"aadhaar/high " + aadhaar}},
		{"before a status code", "", "3123 4567 8909 200 45ms", []string{"aadhaar/medium 3123 4567 8909"}},
		{"file name", "", "/kyc/312345678909_front.pdf", []string{"aadhaar/medium " + aadhaar}},
		{"end of sentence", "", "got 312345678909.", []string{"aadhaar/medium " + aadhaar}},

		{"mistyped but labelled", "aadhaar", "312345678901", []string{"aadhaar/medium 312345678901"}},
		{"mistyped in text", "", "invalid aadhaar 123456789012", []string{"aadhaar/medium 123456789012"}},

		{"wrong checksum", "", "123456789012", nil},
		{"starts with 1", "", "123456789010", nil},
		{"palindrome", "", "222222222222", nil},
		{"longer number", "", "3123456789091", nil},
		{"inside a word", "", "x312345678909", nil},
		{"inside hex", "", "a312345678909f", nil},
		{"decimal fraction", "", "0.312345678909", nil},
		{"decimal number", "", "312345678909.25", nil},
		{"mixed separators", "", "3123-4567 8909", nil},
		{"tail of a UUID", "", "550e8400-e29b-41d4-a716-312345678909", nil},
		{"middle of a UUID", "", "550e8400-3123-4567-8909-446655440000", nil},
	})
}

// A UPI reference that passes the Aadhaar check must not be masked when
// something says what it is.
func TestLabelsOfOtherNumbers(t *testing.T) {
	low := []string{"aadhaar/low " + rrn}
	medium := []string{"aadhaar/medium " + rrn}
	check(t, []testCase{
		{"key", "upi.rrn", rrn, low},
		{"camelCase key", "orderId", rrn, low},
		{"upper-case key", "TXN_ID", rrn, low},
		{"run-together key", "transactionid", rrn, low},
		{"id needed", "request_id", rrn, low},
		{"JSON", "", `{"aadhaar":"XXXX","order_id":"` + rrn + `"}`, low},
		{"logfmt", "", "status=ok utr=" + rrn, low},
		{"prose", "", "UPI txn no. " + rrn + " failed", low},
		{"bank narration", "", "UPI/" + rrn + "/PAYMENT", low},
		{"URL path", "", "/v1/orders/" + rrn, low},
		{"next to an Aadhaar number", "", "aadhaar verified, rrn " + rrn, low},

		// A label only counts when it touches the value.
		{"earlier in the sentence", "", "order placed by " + rrn, medium},
		{"previous sentence", "", "Closed the order. " + rrn, medium},
		{"previous field", "", `{"order_id":"","customer":"` + rrn + `"}`, medium},
		{"another value between", "", "txn 77 " + rrn, medium},
		{"request body", "http.request.body", rrn, medium},
		{"key of a longer text", "order_note", "call " + rrn, medium},
		{"both", "aadhaar_txn_id", rrn, medium},
	})
}

func TestCard(t *testing.T) {
	check(t, []testCase{
		{"bare", "", visa, []string{"card/medium " + visa}},
		{"named", "card_number", visa, []string{"card/high " + visa}},
		{"pan means card here", "pan", visa, []string{"card/high " + visa}},
		{"spaces", "", "paid with 4111 1111 1111 1111 ok", []string{"card/medium 4111 1111 1111 1111"}},
		{"before a status code", "", "4111 1111 1111 1111 200 OK", []string{"card/medium 4111 1111 1111 1111"}},
		{"Amex", "", "3782 822463 10005", []string{"card/medium 3782 822463 10005"}},
		{"Amex in fours", "", "3782 8224 6310 005", []string{"card/medium 3782 8224 6310 005"}},
		{"Diners", "", "3056-930902-5904", []string{"card/medium 3056-930902-5904"}},
		{"Mastercard 2-series", "", "2223003122003222", []string{"card/medium 2223003122003222"}},
		{"RuPay 60", "", "6074819900004939", []string{"card/medium 6074819900004939"}},
		{"RuPay 81", "", "8174819900004934", []string{"card/medium 8174819900004934"}},
		{"mistyped but labelled", "card_number", "4111111111111112", []string{"card/medium 4111111111111112"}},
		{"ID of a card record", "card_id", "4111111111111112", nil},
		{"order", "order_id", visa, []string{"card/low " + visa}},
		{"wrong checksum", "", "4111111111111112", nil},
		{"no such network", "", "1111111111111117", nil},
		{"epoch milliseconds", "", "1767225600000", nil},
		{"epoch nanoseconds", "", "1767225600000000000", nil},
	})
}

func TestPAN(t *testing.T) {
	check(t, []testCase{
		{"bare", "", "ABCPD1234Z", []string{"pan/medium ABCPD1234Z"}},
		{"named", "", "My PAN number is ABBPM4567S with a lot of text beyond it", []string{"pan/high ABBPM4567S"}},
		{"named in lower case", "", "pan=abcpd1234z", []string{"pan/high abcpd1234z"}},
		{"camelCase key", "userPanNo", "ABCPD1234Z", []string{"pan/high ABCPD1234Z"}},
		{"after an escaped tab", "", `\tABCPD1234Z`, []string{"pan/medium ABCPD1234Z"}},
		{"unknown holder type but labelled", "pan", "ABCND1234Z", []string{"pan/medium ABCND1234Z"}},
		{"order code", "order_id", "ABCPD1234Z", []string{"pan/low ABCPD1234Z"}},
		{"unknown holder type", "", "ABCND1234Z", nil},
		{"lower case", "", "abcpd1234z", nil},
		{"company is not pan", "company", "abcpd1234z", nil},
		{"inside a GSTIN", "", "27ABCPD1234Z1Z5", nil},
		{"too long", "", "ABCPD12345Z", nil},
	})
}

func TestSecrets(t *testing.T) {
	auth := func(v ...string) (out []string) {
		for _, s := range v {
			out = append(out, "auth_header/high "+s)
		}
		return
	}
	// Joined here so that secret scanners don't flag this file.
	aws := "AKIA" + "IOSFODNN7EXAMPLE"
	github := "ghp_" + strings.Repeat("a1B2", 9)
	stripe := "sk_live_" + strings.Repeat("a1B2", 6)
	check(t, []testCase{
		{"JWT", "", "token " + jwtText + ".", []string{"jwt/high " + jwtText}},
		{"JWT in JSON", "", `{"t":"` + jwtText + `"}`, []string{"jwt/high " + jwtText}},
		{"JWT cut short", "", jwtText[:60], []string{"jwt/high " + jwtText[:60]}},
		{"JWT in a URL", "", "/cb?id_token=" + jwtText + "&s=1", []string{"jwt/high " + jwtText}},
		{"not a JWT", "", "eyJub3QiOiJhIn0.eyJhIjoxfQ.abc", nil},
		{"not base64", "", "eyJhbGci.x.y", nil},

		{"AWS", "", "key=" + aws, []string{"api_key/high " + aws}},
		{"AWS wrong length", "", aws + "AA", nil},
		{"GitHub", "", github, []string{"api_key/high " + github}},
		{"Stripe", "", stripe, []string{"api_key/high " + stripe}},
		{"prefix only", "", "AKIA ghp_ sk_live_ xoxb-", nil},

		{"semconv key", "http.request.header.authorization", "Bearer x", auth("Bearer x")},
		{"key with underscores", "http.request.header.set_cookie", "a=b", auth("a=b")},
		{"key case", "X-Api-Key", "k", auth("k")},
		{"unrelated key", "authorization_status", "denied", nil},

		{"raw header", "", "GET /\r\nAuthorization: Bearer abc.def\r\nHost: x", auth("Bearer abc.def")},
		{"raw cookie", "", "Cookie: a=b; c=d\r\nHost: x", auth("a=b; c=d")},
		{"digest", "", "Authorization: Digest username=\"a\", response=\"b\"\nHost: x", auth(`Digest username="a", response="b"`)},
		{"header JSON", "", `{"authorization":"Bearer abc","x":1}`, auth("Bearer abc")},
		{"header escaped JSON", "", `{\"cookie\":\"a=\\\"b\\\"; c=d\",\"x\":1}`, auth(`a=\\\"b\\\"; c=d`)},
		{"JSON list", "", `{"set-cookie":["a=b","c=d"],"x":1}`, auth(`a=b","c=d`)},
		{"JSON cut short", "", `{"authorization":"Bearer ab`, auth("Bearer ab")},
		{"Go map", "", "map[Authorization:[Bearer abc] Cookie:[a=b]c; d=e] Host:[x]]", auth("Bearer abc", "a=b]c; d=e")},
		{"logfmt", "", "authorization=Bearer abc method=GET", auth("Bearer abc")},
		{"curl", "", `curl -H 'Authorization: Basic YTpi' -X POST`, auth("Basic YTpi")},
		{"opaque value", "", "x-api-key: 9f8e7d6c5b", auth("9f8e7d6c5b")},
		{"bare bearer", "", "sent Bearer abcdef0123456789 ok", auth("abcdef0123456789")},
		{"bare basic", "", "Basic dXNlcjpwYXNz", auth("dXNlcjpwYXNz")},

		{"prose", "", "authorization: denied for user 5", nil},
		{"prose cookie", "", "cookie: missing", nil},
		{"prose bearer", "", "bearer authentication is required", nil},
		{"prose basic", "", "basic auth disabled", nil},
		{"already redacted", "", `{"authorization":"[REDACTED:auth_header]"} cookie=[REDACTED:auth_header]`, nil},
	})
}

func TestAlignment(t *testing.T) {
	// The window at 1234 can pass the check too. Whatever is reported must
	// cover the whole Aadhaar number.
	for i := range 10 {
		text := fmt.Sprintf("1234 567%d 3123 4567 8909", i)
		covered := false
		for _, m := range Find(text) {
			covered = covered || m.Start <= strings.Index(text, "3123") && m.End == len(text)
		}
		if !covered {
			t.Errorf("%q: got %v", text, Find(text))
		}
	}
}

// Text that repeats a trigger must not make the scan quadratic. At 256 KB a
// quadratic scan takes seconds and a linear one a few milliseconds.
func TestLinearTime(t *testing.T) {
	for _, unit := range []string{
		"eyJ-", "eyJ.", "eyJhbGciOiJIUzI1NiJ9.", "cookie:", "cookie=[", `cookie:"`, `"cookie":["`, "authorization:",
		"authorization:Digest ", "bearer ", "basic ", "basic+", "xoxb-", "AKIA", "1234 ", "1234-", "%20", "3123%20",
		"[HMAC:", "[REDACTED:", `\`, `cookie:"\`, "aadhaar ", "orderId", "9", " ", "ABCPD1234",
	} {
		text := strings.Repeat(unit, 256<<10/len(unit))
		checkFast(t, unit, func() { Find(text) })
	}
}

func checkFast(t *testing.T, unit string, f func()) {
	t.Helper()
	begin := time.Now()
	f()
	if d := time.Since(begin); d > time.Second {
		t.Errorf("%q repeated to 256 KB took %v", unit, d)
	}
}

// FuzzFind plants a value in arbitrary text and checks that it is covered.
func FuzzFind(f *testing.F) {
	for _, s := range []string{"", "id ", "1234 5678 ", "%", "%2", "5", `\`, "[HMAC:", `cookie:"`, "eyJ", "4111 ", "Bearer "} {
		f.Add(uint64(1), s, s)
	}
	f.Fuzz(func(t *testing.T, seed uint64, before, after string) {
		g := synth.New(seed)
		for _, value := range []string{g.Aadhaar(), synth.Group(g.Aadhaar(), " "), g.Card(), synth.Group(g.Card(), "-"), g.PAN(), g.JWT(), g.AWSKeyID()} {
			text := before + "\n" + value + "\n" + after
			start, end := len(before)+1, len(before)+1+len(value)
			covered, last := false, 0
			for _, m := range Find(text) {
				if m.Start < last || m.End <= m.Start || m.End > len(text) || m.Confidence == 0 {
					t.Fatalf("bad match %+v in %q", m, text)
				}
				last = m.End
				covered = covered || m.Start <= start && m.End >= end
			}
			if !covered {
				t.Fatalf("missed %q in %q: %v", value, text, Find(text))
			}
		}
	})
}

func TestConfidenceText(t *testing.T) {
	for _, c := range []Confidence{Low, Medium, High} {
		text, _ := c.MarshalText()
		var got Confidence
		if err := got.UnmarshalText(text); err != nil || got != c {
			t.Errorf("%s came back as %v, %v", text, got, err)
		}
	}
	var c Confidence
	for _, bad := range []string{"", "none", "HIGH"} {
		if c.UnmarshalText([]byte(bad)) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
