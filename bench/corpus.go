package main

import (
	"fmt"
	"strings"

	"github.com/Kshitiz1403/parda/synth"
)

// Record is one telemetry attribute with the sensitive values planted in it.
type Record struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Values []Span `json:"values"`
	Source string `json:"source"` // the template it came from
}

// Span is one planted value, at Value[Start:End].
type Span struct {
	Kind  string `json:"kind"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// Each template is a source name, an attribute key and a value. In the value,
// {a}, {p} and {c} are an Aadhaar number, PAN and card number, with a second
// letter for the format: g for groups of 4, u for URL-encoded, l for lower case.
var templates = [][3]string{
	{"Aadhaar, named", "message", "KYC failed for aadhaar {ag}"},
	{"Aadhaar, named", "http.request.body", `{"name":"Asha","aadhaar_number":"{a}","pan":"{p}"}`},
	{"Aadhaar, named", "url.full", "https://api.example.in/kyc?aadhaar={au}&step=2"},
	{"Aadhaar, named", "customer.aadhaar", "{a}"},
	{"Aadhaar, named", "body", `{\"kyc\":{\"aadhaarNo\":\"{ag}\"}}`},
	{"Aadhaar, not named", "message", "duplicate customer {a}"},
	{"Aadhaar, not named", "message", "no match for {ag}, giving up"},
	{"Aadhaar in a reference field", "http.request.body", `{"reference":"{a}","type":"kyc"}`},
	{"PAN, named", "message", "PAN {p} does not match the name on record"},
	{"PAN, named", "pan", "{pl}"},
	{"PAN, not named", "message", "lookup {p} timed out"},
	{"Card, named", "exception.message", "card {cg} declined: insufficient funds"},
	{"Card, named", "http.request.body", `{"cardNumber":"{c}","expiry":"12/29"}`},
	{"Card, not named", "message", "retrying charge on {c}"},

	{"UPI reference", "message", "UPI txn {rrn} settled in 84ms"},
	{"UPI reference", "upi.rrn", "{rrn}"},
	{"UPI reference", "http.response.body", `{"rrn":"{rrn}","status":"SUCCESS","amount":129900}`},
	{"UPI reference, not named", "message", "settled {rrn} in 84ms"},
	{"12-digit order ID", "order_id", "{n12}"},
	{"12-digit order ID", "message", "order {n12} shipped"},
	{"12-digit customer ID", "customer_id", "{n12}"},
	{"12-digit shipment number", "message", "shipment {n12} is out for delivery"},
	{"16-digit payment ID", "http.response.body", `{"payment_id":"{n16}","status":"captured"}`},
	{"16-digit ledger entry", "message", "posted entry {n16}"},
	{"Timestamp", "timestamp", "{ms}"},
	{"Timestamp", "message", `{"event":"login","at":{ms}000000}`},
	{"Trace ID or UUID", "trace_id", "{hex}"},
	{"Trace ID or UUID", "request_id", "{uuid}"},
	{"Phone number", "message", "OTP sent to 91{m}"},
	{"Phone number", "customer.mobile", "+91 {m}"},
	{"Product code", "sku", "{sku}"},
	{"Plain text", "message", "GET /v1/health 200 in 3ms"},
}

func corpus(seed uint64, perTemplate int) []Record {
	g := synth.New(seed)
	var out []Record
	for range perTemplate {
		for _, t := range templates {
			out = append(out, fill(g, t))
		}
	}
	return out
}

func fill(g *synth.Gen, t [3]string) Record {
	r := Record{Source: t[0], Key: t[1]}
	rest := t[2]
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			r.Value += rest
			return r
		}
		r.Value += rest[:open]
		rest = rest[open:]
		end := strings.IndexByte(rest, '}')
		kind, text := "", ""
		if end > 0 {
			kind, text = value(g, rest[1:end])
		}
		if text == "" { // a brace that belongs to the text
			r.Value += "{"
			rest = rest[1:]
			continue
		}
		if kind != "" {
			r.Values = append(r.Values, Span{kind, len(r.Value), len(r.Value) + len(text)})
		}
		r.Value += text
		rest = rest[end+1:]
	}
}

func value(g *synth.Gen, name string) (kind, text string) {
	switch name {
	case "a":
		return "aadhaar", g.Aadhaar()
	case "ag":
		return "aadhaar", synth.Group(g.Aadhaar(), " ")
	case "au":
		return "aadhaar", synth.Group(g.Aadhaar(), "%20")
	case "p":
		return "pan", g.PAN()
	case "pl":
		return "pan", strings.ToLower(g.PAN())
	case "c":
		return "card", g.Card()
	case "cg":
		return "card", synth.Group(g.Card(), " ")
	case "rrn":
		return "", g.RRN()
	case "n12":
		return "", g.Digits(12)
	case "n16":
		return "", g.Digits(16)
	case "ms":
		return "", fmt.Sprint(g.Epoch())
	case "hex":
		return "", g.Hex(32)
	case "uuid":
		return "", g.Hex(8) + "-" + g.Hex(4) + "-4" + g.Hex(3) + "-a" + g.Hex(3) + "-" + g.Hex(12)
	case "m":
		return "", g.String("6789", 1) + g.String("0123456789", 9)
	case "sku":
		return "", g.String("ABCDEFGHIJKLMNOPQRSTUVWXYZ", 5) + g.String("0123456789", 4) + g.String("ABCDEFGHIJKLMNOPQRSTUVWXYZ", 1)
	}
	return "", ""
}
