package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/Kshitiz1403/parda/detect"
)

// Value redacts an attribute value of any type. A value with nothing to redact
// comes back as it was, with its type. Otherwise a number, error or byte slice
// becomes a string, and a struct, map or slice becomes the maps and slices of
// its JSON form.
//
// Policy.Keys applies inside a value to its JSON field names, joined to key
// with dots.
func (r *Redactor) Value(key string, v any) (out any, drop bool) {
	defer func() {
		if recover() != nil { // such as a MarshalJSON method that panics
			out, drop = r.fail(key), false
		}
	}()
	if a, ok := r.KeyAction(key); ok {
		if a == Keep || v == nil {
			return v, false
		}
		return r.changed(key, v, plain(v))
	}
	switch x := v.(type) {
	case nil, bool, time.Time, time.Duration:
		return v, false
	case string:
		return r.Attr(key, x)
	case int64:
		if x > -minNumber && x < minNumber {
			return v, false
		}
	case uint64:
		if x < minNumber {
			return v, false
		}
	case float64:
		if math.Abs(x) < minNumber {
			return v, false
		}
	case json.Number, []byte, int, uint:
	default:
		return r.composite(key, v)
	}
	return r.changed(key, v, plain(v))
}

// minNumber is the smallest 12-digit number. Nothing shorter can match.
const minNumber = 100_000_000_000

// changed returns v itself if its text needs no redaction, or else the
// redacted text.
func (r *Redactor) changed(key string, v any, text string) (any, bool) {
	out, drop := r.Attr(key, text)
	if out == text {
		return v, drop
	}
	return out, drop
}

func plain(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64) // not 3.1e+11
	}
	return fmt.Sprintf("%+v", v)
}

// composite handles types that a log handler may print either as JSON or with
// %+v. The two show different things: only %+v shows unexported fields, only
// JSON applies field tags. So both are checked.
func (r *Redactor) composite(key string, v any) (any, bool) {
	text := plain(v)
	if err, ok := v.(error); ok {
		if clean, _ := r.rewrite(key, text, false); clean == text {
			return v, false
		}
		return r.Attr(key, err.Error())
	}

	var tree any
	raw, err := json.Marshal(v)
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		err = dec.Decode(&tree)
	}
	if err != nil {
		return r.changed(key, v, text)
	}
	tree, dirty, drop := r.tree(key, tree)
	if !dirty {
		if clean, _ := r.rewrite(key, text, false); clean == text {
			return v, false
		}
		// Only %+v shows the value, so it is in a field JSON leaves out.
		return r.changed(key, v, text)
	}
	return tree, drop
}

// tree redacts decoded JSON in place and reports whether anything changed.
func (r *Redactor) tree(key string, v any) (out any, dirty, drop bool) {
	if _, ok := r.KeyAction(key); !ok {
		switch x := v.(type) {
		case map[string]any:
			if detect.IsCredentialKey(key) {
				break // parsed cookies: the names inside don't show what they are
			}
			for name, child := range x {
				path := name
				if key != "" {
					path = key + "." + name
				}
				newChild, d, dr := r.tree(path, child)
				newName := r.Key(name)
				if newName != name {
					delete(x, name)
				}
				if d || newName != name {
					x[newName] = newChild
					dirty = true
				}
				drop = drop || dr
			}
			return x, dirty, drop
		case []any:
			for i, child := range x {
				newChild, d, dr := r.tree(key, child)
				x[i] = newChild
				dirty, drop = dirty || d, drop || dr
			}
			return x, dirty, drop
		}
	}
	switch v.(type) {
	case nil:
		return v, false, false
	case bool:
		if _, ok := r.KeyAction(key); !ok {
			return v, false, false
		}
	}
	text := plain(v)
	clean, drop := r.Attr(key, text)
	if clean == text {
		return v, false, drop
	}
	return clean, true, drop
}

// Attrs redacts a map of attributes in place. It returns true if the policy
// wants the whole record discarded.
func (r *Redactor) Attrs(attrs map[string]any) (drop bool) {
	for key, v := range attrs {
		out, d := r.Value(key, v)
		drop = drop || d
		newKey := r.Key(key)
		if newKey != key {
			delete(attrs, key)
		}
		attrs[newKey] = out
	}
	return drop
}
