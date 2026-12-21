package detect

import (
	"strings"

	"github.com/Kshitiz1403/parda/internal/checksum"
)

// How card numbers are written in groups, longest first. 15 and 14 digits are
// printed as 4-6-5 and 4-6-4, but people also type them in fours.
var cardGroups = [][]int{
	{4, 4, 4, 4, 3}, {4, 4, 4, 4}, {4, 6, 5}, {4, 4, 4, 3}, {4, 6, 4}, {4, 4, 4, 2},
}

var aadhaarGroups = []int{4, 4, 4}

// number checks the run of digits at i and returns where to scan next. Aadhaar,
// card and PAN values all contain a run of 4 digits, or of 12 to 19.
func (s *scan) number(i int) int {
	end := i
	for end < len(s.text) && isDigit(s.text[end]) {
		end++
	}
	if end-i < 4 {
		return end
	}
	if boundaryBefore(s.text, i) {
		s.numberAt(i, end)
	}
	if i > 0 && s.text[i-1] == '%' && end-i >= 6 {
		s.numberAt(i+2, end) // "%203123..." is a space and then 3123...
	}
	if end-i == 4 {
		s.pan(i)
	}
	return end
}

func (s *scan) numberAt(i, end int) {
	switch n := end - i; {
	case n == 4:
		if !s.groupedCard(i) {
			if end, ok := groups(s.text, i, aadhaarGroups); ok && !isUUID(s.text, i-9) {
				s.aadhaar(i, end)
			}
		}
	case n == 12:
		if !isUUID(s.text, i-24) {
			s.aadhaar(i, end)
		}
	case n >= 13 && n <= 19:
		s.card(i, end, false)
	}
}

func (s *scan) aadhaar(i, end int) {
	if !boundaryAfter(s.text, end) {
		return
	}
	var buf [12]byte
	d := digits(buf[:0], s.text[i:end])
	valid := d[0] >= '2' && !palindrome(d) && checksum.Verhoeff(d)
	if c := s.confidence(wordAadhaar, valid, i, end); c > 0 {
		s.add(Match{Aadhaar, c, i, end})
	}
}

// groupedCard tries every grouping for a valid card first. Only then does it
// accept a labelled number that fails the check.
func (s *scan) groupedCard(i int) bool {
	for _, mustPass := range []bool{true, false} {
		for _, g := range cardGroups {
			if end, ok := groups(s.text, i, g); ok && s.card(i, end, mustPass) {
				return true
			}
		}
	}
	return false
}

func (s *scan) card(i, end int, mustPass bool) bool {
	if !boundaryAfter(s.text, end) {
		return false
	}
	var buf [19]byte
	d := digits(buf[:0], s.text[i:end])
	valid := cardNetwork(d) && checksum.Luhn(d)
	if !valid && mustPass {
		return false
	}
	c := s.confidence(wordCard, valid, i, end)
	if c > 0 {
		s.add(Match{Card, c, i, end})
	}
	return c > 0
}

// cardNetwork reports whether a card network issues numbers with this prefix
// and length. Ranges are from the payment card number article on Wikipedia.
func cardNetwork(d []byte) bool {
	p := 0
	for _, c := range d[:4] {
		p = p*10 + int(c-'0')
	}
	n := len(d)
	in := func(lo, hi int) bool { return p >= lo && p <= hi }
	switch {
	case in(4000, 4999): // Visa
		return n == 13 || n == 16 || n == 19
	case in(5100, 5599), in(2221, 2720): // Mastercard
		return n == 16
	case in(3400, 3499), in(3700, 3799): // American Express
		return n == 15
	case in(3000, 3059), in(3600, 3699), in(3800, 3999): // Diners Club
		return n == 14 || n == 16
	case in(3528, 3589), in(6200, 6299): // JCB, UnionPay
		return n >= 16
	case in(6440, 6599): // Discover, and RuPay's 65
		return n >= 16
	case in(6000, 6099), in(8100, 8299), in(5080, 5089): // RuPay
		return n == 16
	case p == 5018, p == 5020, p == 5038, p == 5893, p == 6304, p == 6759, in(6761, 6763): // Maestro
		return true
	}
	return false
}

// pan checks for a PAN around the four digits at i, such as ABCPD1234F.
func (s *scan) pan(i int) {
	start, end := i-5, i+5
	if start < 0 || end > len(s.text) || !boundaryBefore(s.text, start) || !boundaryAfter(s.text, end) {
		return
	}
	upper := isUpper(s.text[end-1])
	if !isLetter(s.text[end-1]) {
		return
	}
	for _, c := range []byte(s.text[start:i]) {
		if !isLetter(c) {
			return
		}
		upper = upper && isUpper(c)
	}
	// The fourth letter is the type of holder: P is a person, C a company.
	valid := strings.IndexByte("ABCFGHJLPT", s.text[start+3]&^0x20) >= 0
	c := s.confidence(wordPAN, valid, start, end)
	if !upper && !s.named(wordPAN, start, end) {
		return // in lower case the shape is too common to trust on its own
	}
	if c > 0 {
		s.add(Match{PAN, c, start, end})
	}
}

// confidence weighs the check against what the value is called.
func (s *scan) confidence(kind wordClass, valid bool, start, end int) Confidence {
	l := s.label(start)
	switch {
	case valid && l.kinds&kind != 0 && l.other:
		return Medium // "aadhaar_txn_id" could be either
	case valid && l.kinds&kind != 0:
		return High
	case valid && l.other:
		return Low
	case valid && s.named(kind, start, end):
		return High
	case valid:
		return Medium
	case l.direct&kind != 0 && !l.id:
		return Medium
	}
	return 0
}

// groups matches digit groups of the given lengths, all joined by the same
// separator, starting at i. The group at i is known to have the right length.
func groups(text string, i int, lens []int) (end int, ok bool) {
	first := separator(text, i+lens[0])
	if first == "" {
		return 0, false
	}
	end = i + lens[0]
	for _, n := range lens[1:] {
		if separator(text, end) != first {
			return 0, false
		}
		end += len(first)
		if end+n > len(text) {
			return 0, false
		}
		for _, c := range []byte(text[end : end+n]) {
			if !isDigit(c) {
				return 0, false
			}
		}
		end += n
	}
	return end, true
}

// separator returns the group separator at i, if there is one. Besides spaces
// and hyphens it knows a URL-encoded space, a no-break space (common in pasted
// text) and the colon Presidio accepts.
func separator(text string, i int) string {
	if i >= len(text) {
		return ""
	}
	switch text[i] {
	case ' ', '-', ':', '+':
		return text[i : i+1]
	case '%':
		if strings.HasPrefix(text[i:], "%20") {
			return "%20"
		}
	case 0xC2:
		if strings.HasPrefix(text[i:], "\u00a0") {
			return "\u00a0"
		}
	}
	return ""
}

// digits appends the digits of a grouped number to dst. The 20 in a %20
// separator is not part of the number.
func digits(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			i += 2
		} else if isDigit(s[i]) {
			dst = append(dst, s[i])
		}
	}
	return dst
}

func palindrome(d []byte) bool {
	for i := range len(d) / 2 {
		if d[i] != d[len(d)-1-i] {
			return false
		}
	}
	return true
}

// isUUID reports whether a UUID starts at i. Parts of a UUID can be all digits.
func isUUID(text string, i int) bool {
	if i < 0 || i+36 > len(text) {
		return false
	}
	for j, c := range []byte(text[i : i+36]) {
		if j == 8 || j == 13 || j == 18 || j == 23 {
			if c != '-' {
				return false
			}
		} else if !isHex(c) {
			return false
		}
	}
	return true
}
