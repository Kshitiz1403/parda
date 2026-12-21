package detect

import (
	"slices"
	"strings"
	"testing"
)

func TestFields(t *testing.T) {
	want := func(name string) bool { return name == "otp" || name == "password" }
	for _, c := range []struct {
		name, text string
		want       []string
	}{
		{"JSON", `{"otp":"482113","n":1}`, []string{"482113"}},
		{"JSON with spaces", `{ "otp" : "482113" }`, []string{"482113"}},
		{"JSON number", `{"otp":482113,"n":1}`, []string{"482113"}},
		{"last JSON number", `{"a":{"otp":482113},"n":1}`, []string{"482113"}},
		{"escaped JSON", `{\"password\":\"a\\\"b\",\"n\":1}`, []string{`a\\\"b`}},
		{"JSON cut short", `{"password":"hun`, []string{"hun"}},
		{"JSON list", `{"otp":["1","2"],"n":1}`, []string{`1","2`}},
		{"JSON object", `{"otp":{"code":{"v":1}},"n":1}`, []string{`{"code":{"v":1}}`}},
		{"logfmt", `otp=482113 password="a b" n=1`, []string{"482113", "a b"}},
		{"form", `user=a&password=p%26q&n=1`, []string{"p%26q"}},
		{"Go map", `map[n:1 otp:482113 password:a]b]`, []string{"482113", "a]b"}},
		{"JavaScript", `{ otp: '482113', password: 'x' }`, []string{"482113", "x"}},
		{"Ruby", `{"otp"=>"482113"}`, []string{"482113"}},
		{"prose", "the otp: 482113, sent", []string{"482113"}},
		{"punctuation in a password", "password=a,b;c}d ok", []string{"a,b;c}d"}},
		{"two values", "otp=1 otp=2", []string{"1", "2"}},

		{"other names", `{"otp_sent":true,"xotp":"1","my.otp":"2"}`, nil},
		{"no value", `{"otp":"","password":`, nil},
		{"already redacted", `{"otp":"[REDACTED:field]"} otp=[REDACTED:field]`, nil},
		{"not a field", "your otp is 482113", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, f := range Fields(c.text, want) {
				got = append(got, c.text[f.Start:f.End])
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("Fields(%q)\n got %q\nwant %q", c.text, got, c.want)
			}
		})
	}
}

func TestFieldsLinearTime(t *testing.T) {
	never := func(string) bool { return false }
	always := func(string) bool { return true }
	for _, unit := range []string{"a:", "a=", `a:"`, `a:""`, "a:[", "a:{", "a:{}", `a:\"`, "a", ":", " :", `\":`, "a:,", `["a:`} {
		text := strings.Repeat(unit, 256<<10/len(unit))
		for _, want := range []func(string) bool{never, always} {
			checkFast(t, unit, func() { Fields(text, want) })
		}
	}
}
