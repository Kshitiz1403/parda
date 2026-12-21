package pardaslog_test

import (
	"log/slog"
	"os"

	"github.com/Kshitiz1403/parda/pardaslog"
	"github.com/Kshitiz1403/parda/redact"
)

func Example() {
	r, err := redact.New(redact.DefaultPolicy())
	if err != nil {
		panic(err)
	}
	next := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey { // so that the output is always the same
				return slog.Attr{}
			}
			return a
		},
	})
	log := slog.New(pardaslog.NewHandler(next, r))

	log.Info("kyc failed", "aadhaar", "312345678909", "order_id", "634512345673")
	// Output:
	// level=INFO msg="kyc failed" aadhaar=XXXXXXXX8909 order_id=634512345673
}
