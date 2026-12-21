package redact_test

import (
	"fmt"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/redact"
)

func Example() {
	r, err := redact.New(redact.DefaultPolicy())
	if err != nil {
		panic(err)
	}
	fmt.Println(r.String(`{"aadhaar":"3123 4567 8909","rrn":"634512345673"}`))
	fmt.Println(r.String("PAN ABCPD1234Z does not match"))
	fmt.Println(r.String("GET /v1/me Authorization: Bearer 9f8e7d6c5b4a3f2e"))
	// Output:
	// {"aadhaar":"XXXX XXXX 8909","rrn":"634512345673"}
	// PAN XXXXXX234Z does not match
	// GET /v1/me Authorization: [REDACTED:auth_header]
}

func ExamplePolicy() {
	r, err := redact.New(redact.Policy{
		Kinds: map[detect.Kind]redact.Action{
			detect.Aadhaar: redact.Mask,
			detect.PAN:     redact.Hash,
			detect.APIKey:  redact.Drop,
		},
		Keys: map[string]redact.Action{
			"password":    redact.Redact,
			"otp":         redact.Redact,
			"merchant_id": redact.Keep,
		},
		HashKey: []byte("read 32 bytes or more from a secret"),
		OnFinding: func(f redact.Finding) {
			fmt.Println("found", f.Kind, "in", f.Key)
		},
	})
	if err != nil {
		panic(err)
	}
	value, drop := r.Attr("login.otp", "482113")
	fmt.Println(value, drop)
	// Output:
	// found field in login.otp
	// [REDACTED:field] false
}
