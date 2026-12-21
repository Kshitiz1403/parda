# Parda (पर्दा)

[![CI](https://github.com/Kshitiz1403/parda/actions/workflows/ci.yml/badge.svg)](https://github.com/Kshitiz1403/parda/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Kshitiz1403/parda.svg)](https://pkg.go.dev/github.com/Kshitiz1403/parda)

Parda finds and redacts Indian PII and secrets in logs and traces before they leave your network: Aadhaar numbers, PANs, card numbers, JWTs, authorization headers, cookies and API keys.

**Status:** the Go library and the OpenTelemetry Collector processor work, and their API and configuration may still change. The `parda scan` CLI comes next.

## See it work

These lines come from [parda-demo](https://github.com/Kshitiz1403/parda-demo), a made-up payments company that leaks into its telemetry. Red is what a log store would keep without Parda, green is what it keeps with it:

```diff
- kyc-api: kyc request {"aadhaar_number":"9431 6126 5736","otp":"249337","pan":"TCWAB6028A"}
+ kyc-api: kyc request {"aadhaar_number":"XXXX XXXX 5736","otp":"[REDACTED:field]","pan":"XXXXXX028A"}
- payments-api: card 6521 6352 5646 7283 declined: insufficient funds
+ payments-api: card XXXX XXXX XXXX 7283 declined: insufficient funds
- payments-api: bank returned 504, request headers: map[... Authorization:[Bearer qea7AcbVrY6eZ8IgNFbb9Q3TLrstI8uz] ... Cookie:[sid=j7eL3raGXdc2m2A46uuNjy8Q; theme=dark] ...]
+ payments-api: bank returned 504, request headers: map[... Authorization:[[REDACTED:auth_header]] ... Cookie:[[REDACTED:auth_header]] ...]
  payments-api: UPI txn 611074977669 settled
```

The UPI reference in the last line is left alone. It has the shape of an Aadhaar number, but support needs it to trace a payment.

Parda also counts what it removes, by service and attribute, so you know what to fix. Here `kyc-api` stopped logging request bodies at 02:28:

![Leaks stopped per minute for three services. kyc-api's line falls from about 350 to about 100 at 02:28.](docs/demo-chart.png)

![A table of leaks by service, attribute and kind. The top rows are Aadhaar numbers in URLs and OTPs in request bodies.](docs/demo-table.png)

[The whole dashboard](https://github.com/Kshitiz1403/parda-demo/blob/main/docs/dashboard.png) · [Run the demo](https://github.com/Kshitiz1403/parda-demo) with one `docker compose up`

## Two ways to use it

**In the OpenTelemetry Collector**, for every service at once, in any language:

```yaml
processors:
  parda:
    keys:
      password: redact
      otp: redact
```

[pardaprocessor](pardaprocessor) has the settings and a Collector you can build and try in a few minutes. It also counts what it finds by service and attribute, so you can fix the leaks at their source.

**In a Go service**, so that values never leave the process:

```go
r, err := redact.New(redact.DefaultPolicy())
log := slog.New(pardaslog.NewHandler(slog.NewTextHandler(os.Stdout, nil), r))

log.Info("kyc failed", "aadhaar", "312345678909", "order_id", "634512345673")
// level=INFO msg="kyc failed" aadhaar=XXXXXXXX8909 order_id=634512345673
```

You can use both. The second pass leaves the first one's output alone.

```mermaid
flowchart LR
  svc["Go service<br/>pardaslog"] -->|OTLP| recv
  other["Other services"] -->|OTLP| recv
  subgraph collector["OpenTelemetry Collector"]
    recv[Receiver] --> proc[parda processor] --> exp[Exporter]
  end
  exp --> store["Log store<br/>or vendor"]
```

Both numbers in the Go example pass the Aadhaar checksum. Only one is an Aadhaar number.

## Why a checksum isn't enough

A checksum rejects 9 in 10 random numbers, so 1 in 10 still passes. That matters in Indian payments: a UPI reference (RRN) has 12 digits and usually starts with the last digit of the year, so in 2026 it looks just like an Aadhaar number. A tool that trusts the checksum masks a tenth of the references your team debugs payments with.

Parda also reads what the value is called: the attribute key, the JSON field or the word before it.

| Text | Confidence | By default |
| --- | --- | --- |
| `{"aadhaar":"3123 4567 8909"}` | high | masked |
| `312345678909` | medium | masked |
| `aadhaar=312345678901` (a typo, so the checksum fails) | medium | masked |
| `rrn=634512345673` | low | left alone |

A label only lowers confidence when it touches the value. In `order placed by 3123 4567 8909` the word next to the number is "by", so "order" can't hide it.

## Compared with other tools

The same 32,000 made-up telemetry attributes through each tool:

| | Parda | alcatraz | Presidio | Patterns only |
| --- | ---: | ---: | ---: | ---: |
| Named Aadhaar numbers found | 100% | 83% | 83% | 83% |
| Named card numbers found | 100% | 79% | 79% | 80% |
| Labelled UPI references wrongly flagged | 0% | 10% | 10% | 100% |
| UPI references with no label wrongly flagged | 10% | 10% | 10% | 100% |
| Aadhaar numbers in a field called `reference` found | 0% | 100% | 100% | 100% |
| Time per attribute | 0.5 µs | 1.7 µs | 64 µs | 4.9 µs |

We wrote the test data, so read this as how the tools differ, not how they would score on your logs. [bench](bench) has the full results, the caveats and the commands to repeat it.

## What it finds

| Kind | Check | Default action |
| --- | --- | --- |
| `aadhaar` | 12 digits, Verhoeff checksum | mask, keep the last 4 |
| `pan` | shape and holder type (fourth letter) | mask, keep the last 4 |
| `card` | network prefix and length, including RuPay; Luhn checksum | mask, keep the last 4 |
| `jwt` | header decodes to JSON with an `alg` | redact |
| `auth_header` | `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` and `X-Auth-Token` values, and bare bearer and basic credentials | redact |
| `api_key` | AWS, Google, GitHub, GitLab, Slack and Stripe prefixes | redact |

It reads headers the way they turn up in logs: raw dumps, JSON, JSON escaped inside a string, a Go `http.Header` printed with `%v`, logfmt and curl commands.

## Packages

| Package | Use it to |
| --- | --- |
| [`detect`](detect) | find values in text; returns positions, never the values |
| [`redact`](redact) | apply a policy to text, attributes, structs and maps |
| [`pardaslog`](pardaslog) | redact everything a `slog.Logger` writes |
| [`pardaprocessor`](pardaprocessor) | redact logs and traces in an OpenTelemetry Collector |
| [`synth`](synth) | make fake identifiers with valid checksums for your tests |

The library uses only the standard library, and the processor is a separate module so that it stays that way. Both need Go 1.26 or later.

```
go get github.com/Kshitiz1403/parda
```

## Policies

```go
redact.New(redact.Policy{
	Kinds: map[detect.Kind]redact.Action{
		detect.Aadhaar: redact.Mask,
		detect.PAN:     redact.Hash,
		detect.APIKey:  redact.Drop,
	},
	Keys: map[string]redact.Action{
		"password":    redact.Redact, // no pattern can recognise these
		"otp":         redact.Redact,
		"merchant_id": redact.Keep,   // never touch this one
	},
	HashKey:   key, // 32 bytes or more, from your secret store
	OnFinding: func(f redact.Finding) { /* count f.Kind by f.Key */ },
})
```

- **Redact** writes `[REDACTED:pan]`. **Mask** keeps the last 4 characters. **Drop** discards the whole record.
- **Hash** writes a keyed hash, so you can still follow one customer across services. `3123 4567 8909` and `312345678909` hash the same.
- **Keys** also match inside text: with the policy above, `{"otp":"482113"}` in a logged request body becomes `{"otp":"[REDACTED:field]"}`. Without quotes, only the first word after `password:` is removed.
- **Keep** changes nothing but still reports, so you can see what a policy would do before you turn it on.
- A kind you leave out is redacted.

## Threat model

Parda protects against secrets and personal data logged by accident, and so against what a leaked log store or a telemetry vendor would expose.

- If redaction fails on a value, the whole value is replaced with `[REDACTED:error]`.
- Findings carry the kind, action and attribute key, never the value.
- Matching takes linear time, so a hostile log line can't stall it.

It does not protect against:

- someone smuggling data out on purpose
- encoded data, such as base64 bodies or byte slices inside a struct
- passwords, OTPs and other values with no recognisable shape, unless you list their names in `Keys`
- an Aadhaar number under the wrong label, such as `"order_id": "312345678909"`. Set `MinConfidence` to `detect.Low` to catch these, at the cost of masking real order IDs
- names, addresses, phone numbers, email addresses and UPI IDs, which it doesn't detect yet

Masking a number that isn't in quotes, as in `{"aadhaar":312345678909}` inside a string, leaves text that no longer parses as JSON.

## Credits

The Aadhaar and PAN rules started from [Presidio](https://github.com/data-privacy-stack/presidio), and the API key prefixes come from [gitleaks](https://github.com/gitleaks/gitleaks). Both are MIT licensed; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

If you need general PII detection rather than telemetry redaction, look at Presidio (Python) or [alcatraz](https://github.com/hoophq/alcatraz) (Go).

## License

[Apache 2.0](LICENSE)
