// Package synth makes fake identifiers and secrets with valid checksums, for
// tests. Nothing it returns was issued to anyone on purpose, but a random
// 12-digit number that passes the Aadhaar check may exist, so don't send the
// output to a real verification service.
package synth

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"

	"github.com/Kshitiz1403/parda/internal/checksum"
)

const (
	digits = "0123456789"
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lower  = "abcdefghijklmnopqrstuvwxyz"
)

// Gen makes values. The same seed gives the same values in the same order. It
// is not safe for concurrent use.
type Gen struct{ r *rand.Rand }

// New returns a generator.
func New(seed uint64) *Gen { return &Gen{rand.New(rand.NewPCG(seed, 0))} }

// Aadhaar returns 12 digits with a Verhoeff check digit, starting with 2 to 9.
func (g *Gen) Aadhaar() string {
	body := g.String(digits[2:], 1) + g.String(digits, 10)
	return body + string(checksum.VerhoeffDigit([]byte(body)))
}

// PAN returns a Permanent Account Number of a random holder type.
func (g *Gen) PAN() string {
	return g.String(upper, 3) + g.String("ABCFGHJLPT", 1) + g.String(upper, 1) +
		g.String(digits, 4) + g.String(upper, 1)
}

// Card returns a RuPay, Visa, Mastercard or American Express number with a
// Luhn check digit.
func (g *Gen) Card() string {
	kinds := []struct {
		prefix string
		length int
	}{{"60", 16}, {"6521", 16}, {"81", 16}, {"508", 16}, {"4", 16}, {"51", 16}, {"55", 16}, {"2300", 16}, {"37", 15}}
	k := kinds[g.r.IntN(len(kinds))]
	body := k.prefix + g.String(digits, k.length-len(k.prefix)-1)
	return body + string(checksum.LuhnDigit([]byte(body)))
}

// JWT returns a token with a valid shape and a random signature.
func (g *Gen) JWT() string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString(fmt.Appendf(nil, `{"sub":"%s","iat":%d}`, g.String(digits, 8), g.Epoch()/1000)) + "." +
		g.String(lower+upper+digits+"-_", 43)
}

// AWSKeyID returns an AWS access key ID.
func (g *Gen) AWSKeyID() string { return "AKIA" + g.String(upper+digits[2:8], 16) }

// Token returns an opaque token of n letters and digits.
func (g *Gen) Token(n int) string { return g.String(lower+upper+digits, n) }

// RRN returns a UPI retrieval reference number for a day in 2026: the last
// digit of the year, the day of the year and an 8-digit trace number. It has
// the shape of an Aadhaar number, and one in ten passes the checksum too.
func (g *Gen) RRN() string { return fmt.Sprintf("6%03d%s", 1+g.r.IntN(365), g.String(digits, 8)) }

// Epoch returns a Unix time in milliseconds in 2026.
func (g *Gen) Epoch() int64 { return 1767225600000 + g.r.Int64N(365*24*3600*1000) }

// Digits returns n random digits that don't start with 0.
func (g *Gen) Digits(n int) string { return g.String(digits[1:], 1) + g.String(digits, n-1) }

// Hex returns n random hex digits.
func (g *Gen) Hex(n int) string { return g.String("0123456789abcdef", n) }

// String returns n characters picked from chars.
func (g *Gen) String(chars string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[g.r.IntN(len(chars))]
	}
	return string(b)
}

// Group splits s with sep into groups of 4 characters.
func Group(s, sep string) string {
	out := ""
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			out += sep
		}
		out += s[i:min(i+4, len(s))]
	}
	return out
}
