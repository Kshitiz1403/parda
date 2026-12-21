package detect

import "strings"

// wordClass says what a word near a value tells us about it.
type wordClass uint8

const (
	wordAadhaar wordClass = 1 << iota
	wordPAN
	wordCard
	wordOther   // names some other number, such as an order or a timestamp
	wordOtherID // names one only next to "id": "request id", not "request"
	wordFiller  // says nothing: "number", "is"
	wordID

	wordKinds = wordAadhaar | wordPAN | wordCard
)

var words = func() map[string]wordClass {
	m := map[string]wordClass{}
	for class, list := range map[wordClass]string{
		wordAadhaar: "aadhaar aadhar adhaar adhar uidai आधार",
		// Card teams use PAN for "primary account number", so it names both.
		wordPAN | wordCard: "pan",
		wordPAN:            "permanent पैन",
		wordCard: "card cc creditcard debitcard visa mastercard rupay amex maestro diners " +
			"discover jcb कार्ड",
		wordOther: "order ord txn transaction utr rrn stan arn invoice awb tracking ref reference " +
			"trace span traceparent timestamp ts time epoch unix ms millis us micros ns nanos " +
			"offset seq sequence duration latency mobile phone msisdn upi imps",
		wordOtherID: "request req session event message msg payment job batch correlation",
		wordFiller:  "no num number nbr value val is was",
		wordID:      "id",
	} {
		for _, w := range strings.Fields(list) {
			m[w] = class
		}
	}
	return m
}()

// classify looks a word up in lower case, then again without a suffix run
// into it, so that "aadhaarnumber", "cardno", "orderid" and "orders" are understood.
func classify(word string) wordClass {
	var buf [24]byte
	if len(word) > len(buf) {
		return 0
	}
	w := buf[:len(word)]
	for i := range w {
		w[i] = word[i]
		if isUpper(w[i]) {
			w[i] |= 0x20
		}
	}
	if c, ok := words[string(w)]; ok {
		return c
	}
	for _, suffix := range []string{"number", "num", "no", "id", "s"} {
		if n := len(w) - len(suffix); n > 0 && string(w[n:]) == suffix {
			c := words[string(w[:n])]
			if suffix == "id" && c != 0 {
				c |= wordID
			}
			return c
		}
	}
	return 0
}

// label is what the words directly before a value call it.
type label struct {
	kinds  wordClass // kinds named anywhere in the label
	direct wordClass // kinds named by its last meaningful word
	other  bool      // that word names some other number
	id     bool      // it calls the value an ID
}

// label reads backwards from start. In `"order_id":"6123..."` the label is
// order_id. When only separators precede the value, its label is the key.
//
// The label has to touch the value. In "order placed by 3123 4567 8909" the
// word before the number is "by", so "order" can't hide an Aadhaar number.
func (s *scan) label(start int) label {
	var l label
	if !l.read(s.text[:start]) {
		l.read(s.key)
	}
	return l
}

// read reports whether text settled the label.
func (l *label) read(text string) bool {
	named := false // the last meaningful word has been read
	for j, steps := len(text), 0; steps < 8; steps++ {
		gap := j
		for j > 0 && !isWordByte(text[j-1]) {
			if percentEscape(text, j-3) {
				j -= 3
				continue
			}
			c := text[j-1]
			if isDigit(c) || strings.IndexByte(",;{}()|&?\n\r", c) >= 0 ||
				c == '.' && endsSentence(text, j-1) || gap-j >= 16 {
				return true // another value, field or sentence
			}
			if named && c != '_' && c != '.' && c != '-' {
				return true // only the same identifier can add to the label
			}
			j--
		}
		if j == 0 {
			return named
		}
		word := wordBefore(text, j)
		j -= len(word)

		c := classify(word)
		if c&wordID != 0 {
			l.id = l.id || !named
		}
		if c&(wordFiller|wordID) != 0 && c&^(wordFiller|wordID) == 0 {
			continue
		}
		l.kinds |= c & wordKinds
		if !named {
			named = true
			l.direct = c & wordKinds
			l.other = c&wordOther != 0 || c&wordOtherID != 0 && l.id
		}
	}
	return true
}

// endsSentence reports whether the full stop at i does, unlike the one in
// "txn no. 6123...".
func endsSentence(text string, i int) bool {
	return i+1 < len(text) && text[i+1] == ' ' &&
		(i == 0 || !isWordByte(text[i-1]) || !strings.EqualFold(wordBefore(text, i), "no"))
}

// How far from a value a word can be and still vouch for it.
const (
	reachBefore = 48
	reachAfter  = 24
)

// named reports whether the key or a word near text[start:end] names kind.
// Being wrong here only redacts more, so unlike a label it needn't touch.
func (s *scan) named(kind wordClass, start, end int) bool {
	return mentions(s.text[max(0, start-reachBefore):start], kind) ||
		mentions(s.text[end:min(len(s.text), end+reachAfter)], kind) ||
		mentions(s.key, kind)
}

func mentions(text string, kind wordClass) bool {
	for j := len(text); j > 0; {
		if !isWordByte(text[j-1]) {
			j--
			continue
		}
		word := wordBefore(text, j)
		if classify(word)&kind != 0 {
			return true
		}
		j -= len(word)
	}
	return false
}

// wordBefore returns the word that ends at j, splitting camelCase: the word
// before the end of "aadhaarNumber" is "Number", and of "PANNumber" the same.
func wordBefore(text string, j int) string {
	i := j - 1
	for i > 0 && isWordByte(text[i-1]) {
		if isUpper(text[i]) {
			lowerBefore := !isUpper(text[i-1])
			lowerAfter := i+1 < j && !isUpper(text[i+1])
			if lowerBefore || lowerAfter {
				break
			}
		}
		i--
	}
	return text[i:j]
}

// isWordByte accepts letters, including any non-ASCII byte so that Hindi words
// stay whole.
func isWordByte(c byte) bool { return isLetter(c) || c >= 0x80 }
