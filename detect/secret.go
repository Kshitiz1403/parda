package detect

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/Kshitiz1403/parda/internal/marker"
)

// credentialNames are the headers whose value is a credential, in lower case
// with hyphens. "authorization" and "cookie" also cover Proxy-Authorization
// and Set-Cookie in text, where the hyphen starts a new word.
var credentialNames = []string{"authorization", "cookie", "x-api-key", "x-auth-token"}

// IsCredentialKey reports whether an attribute key ends in a credential header
// name. OpenTelemetry records headers as http.request.header.<name>, and older
// instrumentation turned the hyphens into underscores.
//
// [FindAttr] matches the whole value of such a key. Callers that walk nested
// values need this to treat a map under the key, such as parsed cookies, the
// same way.
func IsCredentialKey(key string) bool {
	if i := strings.LastIndexByte(key, '.'); i >= 0 {
		key = key[i+1:]
	}
	if len(key) < len("cookie") || len(key) > len("proxy-authorization") {
		return false
	}
	for _, name := range credentialNames {
		if equalName(key, name) {
			return true
		}
	}
	return equalName(key, "proxy-authorization") || equalName(key, "set-cookie")
}

// equalName compares a header name, ignoring case and treating _ as -.
func equalName(s, name string) bool {
	if len(s) != len(name) {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c == '_' {
			c = '-'
		} else if isUpper(c) {
			c |= 0x20
		}
		if c != name[i] {
			return false
		}
	}
	return true
}

func hasName(text string, i int, name string) bool {
	return i+len(name) <= len(text) && equalName(text[i:i+len(name)], name)
}

// word checks the word that starts at i and returns where to scan next.
func (s *scan) word(i int) int {
	text := s.text
	if i >= s.jwtFrom && strings.HasPrefix(text[i:], "eyJ") { // base64 for {"
		end, ok := jwt(text, i)
		if ok {
			s.add(Match{JWT, High, i, end})
			return end
		}
		s.jwtFrom = end // looking again inside the same run would be quadratic
	}
	if end, ok := apiKey(text, i); ok {
		s.add(Match{APIKey, High, i, end})
		return end
	}
	for _, name := range credentialNames {
		if hasName(text, i, name) {
			if start, end, ok := headerValue(text, i, i+len(name), name == "cookie"); ok {
				s.add(Match{AuthHeader, High, start, end})
				return end
			}
		}
	}
	if start, end, ok := bareCredential(text, i); ok {
		s.add(Match{AuthHeader, High, start, end})
		return end
	}
	return i + 1
}

// jwt matches a token whose header decodes to JSON with an "alg" field. It
// takes everything after the header, so a token cut short by a log line limit
// and a five-part encrypted token both match. If ok is false, end is where the
// header's characters stop.
func jwt(text string, i int) (end int, ok bool) {
	end = i
	for end < len(text) && isBase64URL(text[end]) {
		end++
	}
	if end+1 >= len(text) || text[end] != '.' || !isBase64URL(text[end+1]) {
		return end, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(text[i:end])
	var header struct {
		Alg string `json:"alg"`
	}
	if err != nil || json.Unmarshal(raw, &header) != nil || header.Alg == "" {
		return end, false
	}
	dots := 0
	for end < len(text) && (isBase64URL(text[end]) || text[end] == '.') {
		if text[end] == '.' {
			dots++
		}
		end++
	}
	if dots > 2 && text[end-1] == '.' {
		end-- // the full stop after a complete token
	}
	return end, true
}

func isBase64URL(c byte) bool { return isDigit(c) || isLetter(c) || c == '-' || c == '_' }

// keyRule describes a key by its prefix. The prefixes, lengths and character
// sets come from gitleaks. exact is for keys of one fixed length.
type keyRule struct {
	prefix string
	chars  func(byte) bool
	min    int
	exact  bool
}

var keyRules = func() (byFirst [128][]keyRule) {
	alnum := func(c byte) bool { return isDigit(c) || isLetter(c) }
	base32 := func(c byte) bool { return isUpper(c) || c >= '2' && c <= '7' }
	for _, r := range []keyRule{
		{"AKIA", base32, 16, true}, // AWS access key ID
		{"ASIA", base32, 16, true}, // AWS temporary access key ID
		{"ABIA", base32, 16, true}, // AWS bearer token
		{"ACCA", base32, 16, true}, // AWS context-specific credential
		{"AIza", isBase64URL, 35, false},
		{"ghp_", isBase64URL, 36, false},
		{"gho_", isBase64URL, 36, false},
		{"ghu_", isBase64URL, 36, false},
		{"ghs_", isBase64URL, 36, false},
		{"ghr_", isBase64URL, 36, false},
		{"github_pat_", isBase64URL, 82, false},
		{"glpat-", isBase64URL, 20, false},
		{"xoxb-", isBase64URL, 20, false},
		{"xoxp-", isBase64URL, 20, false},
		{"sk_live_", alnum, 10, false},
		{"sk_test_", alnum, 10, false},
		{"rk_live_", alnum, 10, false},
		{"rk_test_", alnum, 10, false},
	} {
		byFirst[r.prefix[0]] = append(byFirst[r.prefix[0]], r)
	}
	return
}()

func apiKey(text string, i int) (end int, ok bool) {
	for _, r := range keyRules[text[i]] {
		if !strings.HasPrefix(text[i:], r.prefix) {
			continue
		}
		start := i + len(r.prefix)
		end = start
		for end < len(text) && r.chars(text[end]) {
			end++
		}
		if r.exact {
			return end, end-start == r.min && boundaryAfter(text, end)
		}
		return end, end-start >= r.min
	}
	return 0, false
}

// headerValue finds the value after a credential header name in text. name is
// where the header name starts and j where it ends. It reads the ways headers
// show up in logs:
//
//	Authorization: Bearer abc            a raw header dump
//	{"authorization":"Bearer abc"}       JSON, also when escaped inside a string
//	{"cookie":["a=b","c=d"]}             JSON with a list of values
//	map[Authorization:[Bearer abc]]      a Go http.Header printed with %v
//	authorization=abc123 cookie=a=b      logfmt
func headerValue(text string, name, j int, cookie bool) (start, end int, ok bool) {
	j += openQuote(text[j:]) // the quote that closes a JSON field name
	j = skipSpaces(text, j)
	if j >= len(text) || text[j] != ':' && text[j] != '=' {
		return 0, 0, false
	}
	j++
	if j < len(text) && text[j] == '>' {
		j++
	}
	j = skipSpaces(text, j)

	switch {
	case marker.At(text[j:]) > 0:
		return 0, 0, false // already redacted
	case strings.HasPrefix(text[j:], "["):
		start, end = listValue(text, j+1)
	case openQuote(text[j:]) > 0:
		start = j + openQuote(text[j:])
		end = closeQuote(text, start, start-j-1)
	default:
		start = j
		stop := byte(0)
		if name > 0 && text[name-1] == '\'' {
			stop = '\'' // curl -H 'Authorization: ...'
		}
		end = plainValue(text, j, stop, cookie)
	}
	return start, end, end > start && !marker.Is(text[start:end])
}

// plainValue returns the end of an unquoted value. There is no closing quote to
// trust, so the text has to look like a credential: "authorization: denied" and
// "cookie: missing" are ordinary messages.
func plainValue(text string, i int, stop byte, cookie bool) int {
	if cookie {
		// A cookie starts with its name and "=". Checking a bounded prefix keeps
		// "cookie:cookie:cookie:..." linear.
		head := text[i:min(len(text), i+128)]
		if strings.IndexByte(head[:token(head, 0, stop)], '=') < 1 {
			return i
		}
		end := token(text, i, stop)
		for end > i && text[end-1] == ';' { // a=b; c=d
			next := skipSpaces(text, end)
			if next == end || next >= len(text) || text[next] == stop {
				break
			}
			end = token(text, next, stop)
		}
		return end
	}
	end := token(text, i, stop)
	first := text[i:end]
	switch strings.ToLower(first[:min(len(first), 20)]) {
	case "bearer", "basic", "token", "apikey", "negotiate":
		if next := skipSpaces(text, end); next < len(text) && next > end {
			if t := token(text, next, stop); marker.At(text[next:]) == 0 {
				return t
			}
		}
		return i
	case "digest", "hmac", "signature", "aws4-hmac-sha256":
		// Several parameters with spaces between them: take the whole line.
		if n := strings.IndexAny(text[end:], "\r\n"); n >= 0 {
			return end + n
		}
		return len(text)
	}
	if len(first) >= 20 || len(first) >= 8 && strings.ContainsAny(first, "0123456789") {
		return end
	}
	return i
}

// token returns the end of the run of characters at i that can't be the end of
// an unquoted value.
func token(text string, i int, stop byte) int {
	for i < len(text) && text[i] > ' ' && text[i] != '"' && text[i] != '\\' && (stop == 0 || text[i] != stop) {
		i++
	}
	return i
}

// listValue returns the contents of a list that opened just before i. For a
// JSON list it leaves out the outer quotes, so the result is still valid JSON.
func listValue(text string, i int) (start, end int) {
	start = i
	if n := openQuote(text[i:]); n > 0 {
		start = i + n
		for end = start; ; {
			end = closeQuote(text, end, n-1)
			next := min(len(text), end+n)
			for next < len(text) && (text[next] == ',' || text[next] == ' ') {
				next++
			}
			if openQuote(text[next:]) != n {
				return start, end
			}
			end = next + n
		}
	}
	for end = i; end < len(text); end++ {
		// A cookie value may contain ], so look at what follows it.
		if text[end] == ']' && (end+1 == len(text) || strings.IndexByte(" ]},\r\n\t\"\\", text[end+1]) >= 0) {
			break
		}
	}
	return start, end
}

// openQuote returns the length of the quote that s starts with, counting the
// backslashes of an escaped one, or 0.
func openQuote(s string) int {
	n := 0
	for n < len(s) && n < 8 && s[n] == '\\' {
		n++
	}
	if n < len(s) && (s[n] == '"' || s[n] == '\'') {
		return n + 1
	}
	return 0
}

// closeQuote returns where the quoted value that starts at i ends. The opening
// quote had this many backslashes; a quote with more is part of the value. A
// value that never closes was cut short and runs to the end.
func closeQuote(text string, i, backslashes int) int {
	quote := text[i-1]
	for j := i; j < len(text); j++ {
		if text[j] != quote {
			continue
		}
		n := 0
		for j-n > i && n <= backslashes && text[j-n-1] == '\\' {
			n++
		}
		if n <= backslashes {
			return j - n
		}
	}
	return len(text)
}

// bareCredential matches a bearer token or basic credential with no header name
// in front, and returns only the token.
func bareCredential(text string, i int) (start, end int, ok bool) {
	var basic bool
	switch {
	case hasName(text, i, "bearer"):
		start = i + len("bearer")
	case hasName(text, i, "basic"):
		start, basic = i+len("basic"), true
	default:
		return 0, 0, false
	}
	if strings.HasPrefix(text[start:], "%20") {
		start += 3
	} else if next := skipSpaces(text, start); next > start {
		start = next
	} else {
		return 0, 0, false
	}
	hasDigit := false
	for end = start; end < len(text) && (isBase64URL(text[end]) || strings.IndexByte(".~+/=", text[end]) >= 0); end++ {
		hasDigit = hasDigit || isDigit(text[end])
	}
	if basic {
		// Basic credentials are base64 for "user:password".
		raw, err := base64.StdEncoding.DecodeString(text[start:end])
		return start, end, err == nil && strings.IndexByte(string(raw), ':') >= 0
	}
	return start, end, end-start >= 32 || end-start >= 16 && hasDigit
}

func skipSpaces(text string, i int) int {
	for i < len(text) && text[i] == ' ' {
		i++
	}
	return i
}
