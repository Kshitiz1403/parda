package detect

import (
	"strings"

	"github.com/Kshitiz1403/parda/internal/marker"
)

// Field is a named value inside text, at text[Start:End].
type Field struct {
	Name       string
	Start, End int
}

// Fields returns the values in text whose name is wanted, in order and without
// overlaps. It finds passwords, one-time codes and other values that only their
// name gives away. It reads "name":"value" in JSON, also when escaped inside a
// string, and name=value or name: value in logfmt, URLs and printed Go maps.
//
// A value without quotes ends at the first space, so only the first word of
// "password: two words" is found.
func Fields(text string, want func(name string) bool) []Field {
	var out []Field
	for i := 0; i < len(text); {
		if text[i] != ':' && text[i] != '=' {
			i++
			continue
		}
		name := nameBefore(text, i)
		i++
		if name == "" || !want(name) {
			continue
		}
		start, end := fieldValue(text, i)
		if end > start && !marker.Is(text[start:end]) {
			out = append(out, Field{name, start, end})
		}
		i = max(i, end)
	}
	return out
}

const maxName = 64

// nameBefore returns the name that ends before the : or = at i.
func nameBefore(text string, i int) string {
	for i > 0 && text[i-1] == ' ' {
		i--
	}
	if i > 0 && (text[i-1] == '"' || text[i-1] == '\'') {
		i--
		for i > 0 && text[i-1] == '\\' {
			i--
		}
	}
	start := i
	for start > 0 && i-start <= maxName && isNameByte(text[start-1]) {
		start--
	}
	if i-start > maxName {
		return ""
	}
	return text[start:i]
}

func isNameByte(c byte) bool {
	return isWordByte(c) || isDigit(c) || c == '_' || c == '-' || c == '.'
}

func fieldValue(text string, i int) (start, end int) {
	if i < len(text) && text[i] == '>' { // Ruby's =>
		i++
	}
	i = skipSpaces(text, i)
	switch {
	case marker.At(text[i:]) > 0:
		return i, i // already redacted
	case strings.HasPrefix(text[i:], "["):
		return listValue(text, i+1)
	case strings.HasPrefix(text[i:], "{"):
		return i, closeBrace(text, i)
	case openQuote(text[i:]) > 0:
		n := openQuote(text[i:])
		return i + n, closeQuote(text, i+n, n-1)
	}
	for end = i; end < len(text); end++ {
		switch c := text[end]; {
		case c <= ' ', c == '"', c == '&':
			return i, end
		case strings.IndexByte(",;)]}", c) >= 0:
			// These can be part of a password, unless what follows shows that
			// the value is over.
			if end+1 == len(text) || strings.IndexByte(" \t\r\n\"'\\,;)]}", text[end+1]) >= 0 {
				return i, end
			}
		}
	}
	return i, end
}

// closeBrace returns the end of the object that opens at i. An object that was
// cut short runs to the end of the text.
func closeBrace(text string, i int) int {
	depth := 0
	for ; i < len(text); i++ {
		switch text[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return i
}
