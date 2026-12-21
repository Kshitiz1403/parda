// Package pardaslog redacts log records before another slog.Handler writes them.
//
//	r, err := redact.New(redact.DefaultPolicy())
//	log := slog.New(pardaslog.NewHandler(slog.NewJSONHandler(os.Stdout, nil), r))
package pardaslog

import (
	"context"
	"log/slog"

	"github.com/Kshitiz1403/parda/redact"
)

// Handler redacts the message, attribute keys and attribute values of each
// record and passes the result on. Group names count as part of an attribute's
// key: inside the group "request", "otp" has the key "request.otp".
type Handler struct {
	next   slog.Handler
	r      *redact.Redactor
	prefix string // open groups, each followed by a dot
	drop   bool   // an attribute added by WithAttrs calls for a drop
}

// NewHandler returns a Handler that writes to next.
func NewHandler(next slog.Handler, r *redact.Redactor) *Handler {
	return &Handler{next: next, r: r}
}

func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return !h.drop && h.next.Enabled(ctx, level)
}

func (h *Handler) Handle(ctx context.Context, rec slog.Record) error {
	message, drop := h.r.Attr("", rec.Message)
	out := slog.NewRecord(rec.Time, rec.Level, message, rec.PC)
	rec.Attrs(func(a slog.Attr) bool {
		clean, d := h.attr(h.prefix, a)
		out.AddAttrs(clean)
		drop = drop || d
		return true
	})
	if drop || h.drop {
		return nil
	}
	return h.next.Handle(ctx, out)
}

func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean, drop := h.attrs(h.prefix, attrs)
	h2 := *h
	h2.next = h.next.WithAttrs(clean)
	h2.drop = h.drop || drop
	return &h2
}

func (h *Handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	h2 := *h
	h2.next = h.next.WithGroup(h.r.Key(name))
	h2.prefix = h.prefix + name + "."
	return &h2
}

func (h *Handler) attrs(prefix string, attrs []slog.Attr) (out []slog.Attr, drop bool) {
	out = make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		var d bool
		out[i], d = h.attr(prefix, a)
		drop = drop || d
	}
	return out, drop
}

func (h *Handler) attr(prefix string, a slog.Attr) (slog.Attr, bool) {
	key := prefix + a.Key
	v := a.Value.Resolve()
	drop := false
	switch v.Kind() {
	case slog.KindString:
		var s string
		s, drop = h.r.Attr(key, v.String())
		v = slog.StringValue(s)
	case slog.KindGroup:
		if action, ok := h.r.KeyAction(key); ok {
			if action != redact.Keep {
				var s string
				s, drop = h.r.Attr(key, v.String())
				v = slog.StringValue(s)
			}
			break
		}
		if a.Key != "" { // a group without a name is inlined
			prefix = key + "."
		}
		var group []slog.Attr
		group, drop = h.attrs(prefix, v.Group())
		v = slog.GroupValue(group...)
	default:
		var x any
		x, drop = h.r.Value(key, v.Any())
		v = slog.AnyValue(x)
	}
	return slog.Attr{Key: h.r.Key(a.Key), Value: v}, drop
}
