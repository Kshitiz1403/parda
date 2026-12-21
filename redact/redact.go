// Package redact applies a policy to what package detect finds: it removes,
// masks or hashes each value, or drops the record.
//
//	r, err := redact.New(redact.DefaultPolicy())
//	r.String("aadhaar 3123 4567 8909") // "aadhaar XXXX XXXX 8909"
package redact

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/internal/marker"
)

// Action is what to do with a sensitive value.
type Action uint8

const (
	// Redact replaces the value with a marker such as [REDACTED:jwt]. It is
	// the zero value, so a kind that a policy forgets is removed.
	Redact Action = iota
	// Mask replaces all but the last 4 characters with X and keeps separators.
	// A value shorter than 10 characters is masked in full.
	Mask
	// Hash replaces the value with a keyed hash (HMAC-SHA256), so that equal
	// values can still be matched up. Spacing and case don't affect it.
	Hash
	// Drop asks the caller to discard the whole record.
	Drop
	// Keep reports the value and leaves it in place.
	Keep
)

func (a Action) String() string {
	if int(a) < len(actionNames) {
		return actionNames[a]
	}
	return fmt.Sprintf("Action(%d)", a)
}

var actionNames = []string{"redact", "mask", "hash", "drop", "keep"}

// MarshalText returns the action's name in lower case.
func (a Action) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

// UnmarshalText reads what MarshalText writes, for use in configuration files.
func (a *Action) UnmarshalText(text []byte) error {
	i := slices.Index(actionNames, string(text))
	if i < 0 {
		return fmt.Errorf("unknown action %q: want one of %s", text, strings.Join(actionNames, ", "))
	}
	*a = Action(i)
	return nil
}

// Kinds that only appear in findings and markers.
const (
	// Field is a value replaced because of a rule in Policy.Keys.
	Field detect.Kind = "field"
	// Failed is a value removed because redaction failed. See [Redactor.Attr].
	Failed detect.Kind = "error"
)

// Policy says what to do with each value.
type Policy struct {
	// Kinds sets the action for each kind. A kind that isn't listed is redacted.
	Kinds map[detect.Kind]Action

	// Keys sets the action for the whole value of an attribute, whatever it
	// contains. Use it for fields that no pattern can recognise, such as
	// "password" or "otp", and with Keep as an allowlist. A key matches the
	// full attribute key or the part after its last dot, ignoring case.
	//
	// The rule also applies to fields inside text, such as {"otp":"482113"} in
	// a logged request body or otp=482113 in a message. See [detect.Fields].
	Keys map[string]Action

	// MinConfidence is the lowest confidence to act on. The default is Medium.
	// Low also acts on numbers that are labelled as something else.
	MinConfidence detect.Confidence

	// HashKey is the secret for Hash, at least 32 bytes. Without a secret key a
	// hash protects nothing: all valid Aadhaar numbers can be hashed in hours.
	HashKey []byte

	// OnFinding, if set, is called for every value acted on. It must be safe
	// for concurrent use.
	OnFinding func(Finding)
}

// DefaultPolicy masks Aadhaar numbers, PANs and card numbers down to their last
// 4 characters and redacts everything else.
func DefaultPolicy() Policy {
	return Policy{Kinds: map[detect.Kind]Action{
		detect.Aadhaar: Mask,
		detect.PAN:     Mask,
		detect.Card:    Mask,
	}}
}

// Finding describes a value that was acted on. It never holds the value.
type Finding struct {
	Kind       detect.Kind
	Action     Action
	Confidence detect.Confidence
	Key        string // attribute key, itself redacted
}

// Redactor applies a policy. It is safe for concurrent use.
type Redactor struct {
	policy Policy
	keys   map[string]Action
}

// New checks the policy and returns a Redactor for it.
func New(p Policy) (*Redactor, error) {
	if p.MinConfidence == 0 {
		p.MinConfidence = detect.Medium
	}
	if p.MinConfidence > detect.High {
		return nil, fmt.Errorf("redact: unknown confidence %d", p.MinConfidence)
	}
	r := &Redactor{policy: p, keys: make(map[string]Action, len(p.Keys))}
	r.policy.Kinds = make(map[detect.Kind]Action, len(p.Kinds))
	r.policy.HashKey = slices.Clone(p.HashKey)

	hashes := false
	for kind, a := range p.Kinds {
		if !slices.Contains(detect.Kinds(), kind) {
			return nil, fmt.Errorf("redact: unknown kind %q", kind)
		}
		if a > Keep {
			return nil, fmt.Errorf("redact: unknown action for kind %q", kind)
		}
		hashes = hashes || a == Hash
		r.policy.Kinds[kind] = a
	}
	for key, a := range p.Keys {
		if a > Keep {
			return nil, fmt.Errorf("redact: unknown action for key %q", key)
		}
		hashes = hashes || a == Hash
		r.keys[strings.ToLower(key)] = a
	}
	if hashes && len(p.HashKey) < 32 {
		return nil, errors.New("redact: the hash action needs a HashKey of at least 32 bytes")
	}
	return r, nil
}

// WithOnFinding returns a copy of r that reports to f instead of
// Policy.OnFinding. It is cheap enough to call for every batch, for example to
// count findings by the service they came from.
func (r *Redactor) WithOnFinding(f func(Finding)) *Redactor {
	r2 := *r
	r2.policy.OnFinding = f
	return &r2
}

// String redacts text that has no attribute key, such as a log message.
func (r *Redactor) String(text string) string {
	out, _ := r.Attr("", text)
	return out
}

// Attr redacts an attribute value. If drop is true, the policy wants the whole
// record discarded; out is safe to use even then.
//
// If redaction panics, the whole value is replaced with [REDACTED:error] and
// reported as [Failed], because a value that couldn't be checked can't be
// trusted.
func (r *Redactor) Attr(key, value string) (out string, drop bool) {
	defer func() {
		if recover() != nil {
			out, drop = r.fail(key), false
		}
	}()
	if a, ok := r.KeyAction(key); ok {
		if a == Keep || value == "" || marker.Is(value) {
			return value, false
		}
		r.report(Field, a, detect.High, key)
		return r.apply(Field, a, value), a == Drop
	}
	return r.rewrite(key, value, true)
}

// Key redacts an attribute key. Keys carry values too, for example when a map
// is keyed by Aadhaar number.
func (r *Redactor) Key(key string) (out string) {
	defer func() {
		if recover() != nil {
			out = marker.Redacted(string(Failed))
		}
	}()
	out, _ = r.rewrite("", key, false)
	return out
}

// KeyAction returns the action that Policy.Keys sets for a key, if any.
func (r *Redactor) KeyAction(key string) (Action, bool) {
	if len(r.keys) == 0 || key == "" {
		return 0, false
	}
	key = strings.ToLower(key)
	a, ok := r.keys[key]
	if i := strings.LastIndexByte(key, '.'); !ok && i >= 0 {
		a, ok = r.keys[key[i+1:]]
	}
	return a, ok
}

// edit is one change to make to a text.
type edit struct {
	start, end int
	kind       detect.Kind
	action     Action
	confidence detect.Confidence
	key        string
}

// edits lists what to change in value: the fields that Policy.Keys names and
// the values that detect finds, ordered by where they start.
func (r *Redactor) edits(key, value string) (out []edit) {
	if len(r.keys) > 0 {
		for _, f := range detect.Fields(value, r.hasKeyAction) {
			a, _ := r.KeyAction(f.Name)
			name := f.Name
			if key != "" {
				name = key + "." + f.Name
			}
			out = append(out, edit{f.Start, f.End, Field, a, detect.High, name})
		}
	}
	fields := len(out)
	for _, m := range detect.FindAttr(key, value) {
		if m.Confidence >= r.policy.MinConfidence && !marker.Is(value[m.Start:m.End]) {
			out = append(out, edit{m.Start, m.End, m.Kind, r.policy.Kinds[m.Kind], m.Confidence, key})
		}
	}
	if fields > 0 && fields < len(out) {
		slices.SortStableFunc(out, func(a, b edit) int { return cmp.Compare(a.start, b.start) })
	}
	return out
}

func (r *Redactor) hasKeyAction(name string) bool {
	_, ok := r.KeyAction(name)
	return ok
}

func (r *Redactor) rewrite(key, value string, report bool) (string, bool) {
	var b strings.Builder
	copied := 0  // value[:copied] is dealt with
	settled := 0 // nothing before this may be edited again
	drop := false
	for _, e := range r.edits(key, value) {
		if e.end <= settled {
			continue // inside a field with its own rule, or inside the last edit
		}
		e.start = max(e.start, settled)
		if e.action == Keep {
			if e.kind == Field {
				settled = e.end // an allowlist: leave what is inside alone too
			} else if report {
				r.report(e.kind, e.action, e.confidence, e.key)
			}
			continue
		}
		if report {
			r.report(e.kind, e.action, e.confidence, e.key)
		}
		drop = drop || e.action == Drop
		b.WriteString(value[copied:e.start])
		b.WriteString(r.apply(e.kind, e.action, value[e.start:e.end]))
		copied, settled = e.end, e.end
	}
	if copied == 0 {
		return value, false
	}
	b.WriteString(value[copied:])
	return b.String(), drop
}

func (r *Redactor) apply(kind detect.Kind, a Action, value string) string {
	switch a {
	case Mask:
		return mask(value)
	case Hash:
		return marker.Hashed(string(kind), r.hash(kind, value))
	default:
		return marker.Redacted(string(kind))
	}
}

func (r *Redactor) report(kind detect.Kind, a Action, c detect.Confidence, key string) {
	if r.policy.OnFinding != nil {
		r.policy.OnFinding(Finding{Kind: kind, Action: a, Confidence: c, Key: r.Key(key)})
	}
}

// fail reports a failure and returns the marker for it. OnFinding may be what
// panicked, so a second panic is swallowed.
func (r *Redactor) fail(key string) (out string) {
	defer func() { _ = recover() }()
	out = marker.Redacted(string(Failed))
	r.report(Failed, Redact, detect.High, key)
	return out
}

// hash returns 128 bits of the HMAC in hex. The kind is part of the input, so
// the same text found as two kinds can't be linked.
func (r *Redactor) hash(kind detect.Kind, value string) string {
	mac := hmac.New(sha256.New, r.policy.HashKey)
	mac.Write([]byte(kind))
	mac.Write([]byte{0})
	switch kind {
	case detect.Aadhaar, detect.PAN, detect.Card:
		value = canonical(value)
	}
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// canonical strips separators and case, so that "3123 4567 8909" and
// "312345678909" hash the same.
func canonical(value string) string {
	value = strings.ReplaceAll(value, "%20", "")
	return strings.Map(func(c rune) rune {
		switch {
		case c >= '0' && c <= '9', c >= 'A' && c <= 'Z':
			return c
		case c >= 'a' && c <= 'z':
			return c - 'a' + 'A'
		}
		return -1
	}, value)
}

func mask(value string) string {
	value = strings.ReplaceAll(value, "%20", " ")
	total := 0
	for _, c := range value {
		if !separates(c) {
			total++
		}
	}
	visible := 4
	if total < 10 {
		visible = 0
	}
	var b strings.Builder
	for i, c := range value {
		switch {
		case separates(c):
			b.WriteRune(c)
		case total > visible:
			b.WriteByte('X')
			total--
		default:
			b.WriteString(value[i:])
			return b.String()
		}
	}
	return b.String()
}

func separates(c rune) bool {
	return c == '\u00a0' || c < utf8.RuneSelf && strings.ContainsRune(" -:+.,;/@", c)
}
