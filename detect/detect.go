// Package detect finds Indian PII and secrets in telemetry text.
//
// It reads the text once, left to right, and confirms each candidate with a
// checksum or a structural check. A checksum alone is weak evidence: one in ten
// random 12-digit numbers passes the Aadhaar check, and UPI transaction
// references have the same shape. So the detector also reads what the value is
// called (the attribute key, the JSON field, the word before it) and reports
// how sure it is as a [Confidence].
//
// A [Match] holds positions and never the value itself, so logging a match
// can't leak what was found.
package detect

import (
	"fmt"

	"github.com/Kshitiz1403/parda/internal/marker"
)

// Kind is a type of sensitive value.
type Kind string

const (
	Aadhaar    Kind = "aadhaar"     // 12 digits with a Verhoeff check digit
	PAN        Kind = "pan"         // income tax Permanent Account Number
	Card       Kind = "card"        // payment card number
	JWT        Kind = "jwt"         // JSON Web Token
	AuthHeader Kind = "auth_header" // value of a credential header, or a bare bearer or basic credential
	APIKey     Kind = "api_key"     // AWS, Google, GitHub, GitLab, Slack or Stripe key
)

// Kinds returns every kind the package detects.
func Kinds() []Kind { return []Kind{Aadhaar, PAN, Card, JWT, AuthHeader, APIKey} }

// Confidence says how strong the evidence for a match is.
type Confidence uint8

const (
	// Low: the value passes its check, but its label says it is something
	// else, such as an order ID or a UPI reference.
	Low Confidence = iota + 1
	// Medium: the value passes its check and nothing names it, or its label
	// names it but the check fails, as with a mistyped Aadhaar number.
	Medium
	// High: the value passes its check and is named nearby, or its structure
	// leaves no doubt.
	High
)

func (c Confidence) String() string {
	switch c {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	}
	return "none"
}

// MarshalText returns "low", "medium" or "high".
func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// UnmarshalText reads what MarshalText writes, for use in configuration files.
func (c *Confidence) UnmarshalText(text []byte) error {
	for _, v := range []Confidence{Low, Medium, High} {
		if v.String() == string(text) {
			*c = v
			return nil
		}
	}
	return fmt.Errorf("unknown confidence %q: want low, medium or high", text)
}

// Match is one sensitive value, at text[Start:End].
type Match struct {
	Kind       Kind
	Confidence Confidence
	Start, End int
}

// Find returns the matches in text, in order and without overlaps.
func Find(text string) []Match { return FindAttr("", text) }

// FindAttr is Find for an attribute value. The key counts as evidence:
// "customer.aadhaar" raises confidence and "order_id" lowers it. The value of
// a credential header such as "http.request.header.authorization" always
// matches in full.
func FindAttr(key, value string) []Match {
	if value == "" {
		return nil
	}
	if IsCredentialKey(key) {
		return []Match{{AuthHeader, High, 0, len(value)}}
	}
	s := scan{key: key, text: value}
	s.run()
	return s.out
}

type scan struct {
	key, text string
	out       []Match
	jwtFrom   int // no JWT starts before this offset
}

// What a byte can begin.
const (
	digit = iota + 1
	letter
	bracket
)

var starts = func() (t [256]byte) {
	for c := '0'; c <= '9'; c++ {
		t[c] = digit
	}
	// First letters of the header names, schemes and key prefixes in secret.go.
	for _, c := range "aAbBcCegrsxX" {
		t[c] = letter
	}
	t['['] = bracket
	return
}()

func (s *scan) run() {
	for i := 0; i < len(s.text); {
		switch starts[s.text[i]] {
		case digit:
			i = s.number(i)
		case letter:
			if boundaryBefore(s.text, i) {
				i = s.word(i)
			} else {
				i++
			}
		case bracket:
			i += max(1, marker.At(s.text[i:]))
		default:
			i++
		}
	}
}

// add records a match. An overlap can only be with the last match. Joining the two matters for masking: if only
// the first were masked, its visible last four digits could complete the second.
func (s *scan) add(m Match) {
	if n := len(s.out); n > 0 && m.Start < s.out[n-1].End {
		last := &s.out[n-1]
		if m.End > last.End {
			last.End = m.End
			last.Confidence = max(last.Confidence, m.Confidence)
		}
		return
	}
	s.out = append(s.out, m)
}

// boundaryBefore reports whether a value can start at i: the byte before is not
// part of a longer word or number. A percent escape (%20) and an escaped
// newline or tab (\n inside a JSON string) end in a letter or digit but are
// boundaries too.
func boundaryBefore(text string, i int) bool {
	if i == 0 {
		return true
	}
	c := text[i-1]
	switch {
	case isDigit(c):
		return percentEscape(text, i-3)
	case isLetter(c):
		return percentEscape(text, i-3) ||
			i >= 2 && text[i-2] == '\\' && (c == 'n' || c == 't' || c == 'r')
	case c == '.': // the fraction of a decimal number
		return i < 2 || !isDigit(text[i-2]) || !isDigit(text[i])
	}
	return true
}

// boundaryAfter reports whether a value can end at i.
func boundaryAfter(text string, i int) bool {
	if i >= len(text) {
		return true
	}
	c := text[i]
	if c == '.' {
		return i+1 >= len(text) || !isDigit(text[i+1]) || !isDigit(text[i-1])
	}
	return !isDigit(c) && !isLetter(c)
}

func percentEscape(text string, i int) bool {
	return i >= 0 && i+2 < len(text) && text[i] == '%' && isHex(text[i+1]) && isHex(text[i+2])
}

func isDigit(c byte) bool  { return c-'0' <= 9 }
func isLetter(c byte) bool { return (c|0x20)-'a' <= 25 }
func isUpper(c byte) bool  { return c-'A' <= 25 }
func isHex(c byte) bool    { return isDigit(c) || (c|0x20)-'a' <= 5 }
