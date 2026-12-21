// Package marker defines the text Parda writes in place of a value. The
// detectors skip markers, so telemetry that passes through Parda twice (in the
// service, then in the collector) comes out the same as after the first pass.
package marker

import "strings"

const (
	redacted = "[REDACTED:"
	hashed   = "[HMAC:"
	hashLen  = 32
)

// Redacted returns the marker for a removed value, such as [REDACTED:jwt].
func Redacted(kind string) string { return redacted + kind + "]" }

// Hashed returns the marker for a hashed value. hash must be 32 hex digits.
func Hashed(kind, hash string) string { return hashed + kind + ":" + hash + "]" }

// At returns the length of the marker that s starts with, or 0. The match is
// strict, so ordinary text can't pose as a marker and carry a value past Parda.
func At(s string) int {
	if rest, ok := strings.CutPrefix(s, redacted); ok {
		n := kindLen(rest)
		if n > 0 && n < len(rest) && rest[n] == ']' {
			return len(redacted) + n + 1
		}
		return 0
	}
	if rest, ok := strings.CutPrefix(s, hashed); ok {
		n := kindLen(rest)
		end := n + 1 + hashLen
		if n == 0 || end >= len(rest) || rest[n] != ':' || rest[end] != ']' {
			return 0
		}
		for _, c := range []byte(rest[n+1 : end]) {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return 0
			}
		}
		return len(hashed) + end + 1
	}
	return 0
}

// Is reports whether s is exactly one marker.
func Is(s string) bool { return s != "" && At(s) == len(s) }

func kindLen(s string) int {
	n := 0
	for n < len(s) && n < 32 && (s[n] >= 'a' && s[n] <= 'z' || s[n] == '_') {
		n++
	}
	return n
}
