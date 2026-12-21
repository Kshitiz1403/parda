<h1 align="center">
  <img src="docs/hero.png" alt="Parda (पर्दा, curtain): redact Indian PII and secrets from OpenTelemetry logs and traces">
</h1>

**Parda** is an OpenTelemetry Collector processor and Go library that finds and redacts Indian PII and secrets in logs and traces: Aadhaar numbers, PANs, card numbers including RuPay, OTPs, JWTs, auth headers and API keys.

It masks the Aadhaar number, and leaves the UPI reference that looks just like it.

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/before-after-dark.png">
  <img src="docs/before-after-light.png" alt="Four log lines before and after Parda. In a JSON request body, the Aadhaar number becomes XXXX XXXX 5736, the OTP becomes [REDACTED:field] and the PAN becomes XXXXXX028A. A card number keeps only its last four digits, and a bearer token becomes [REDACTED:auth_header]. The line UPI txn 611074977669 settled is unchanged: a UPI reference, shaped like an Aadhaar number.">
</picture></p>

These lines come from [parda-demo](https://github.com/Kshitiz1403/parda-demo), a made-up payments company that leaks into its telemetry. In one run of its end-to-end test, none of 733 leaked values got past Parda, all 154 UPI references stayed readable, and all 20 traces with an Aadhaar number in the URL were masked.

## A checksum isn't enough to find Aadhaar numbers

One in ten random 12-digit numbers passes the Aadhaar checksum. A UPI reference has 12 digits too, so a tool that trusts the checksum masks a tenth of the references your team uses to trace a payment.

Parda also reads the label: the attribute key, the JSON field or the word before the value.

| Text | Confidence | By default |
| :-- | :-- | :-- |
| `{"aadhaar":"3123 4567 8909"}` | high | masked |
| `312345678909` | medium | masked |
| `aadhaar=312345678901`, a typo that fails the checksum | medium | masked |
| `rrn=634512345673` | low | left alone |

## Use it in the OpenTelemetry Collector or in Go

In the **OpenTelemetry Collector**, for every service at once, in any language:

```yaml
processors:
  parda:
    keys:
      password: redact
      otp: redact
```

[pardaprocessor](pardaprocessor) has the settings and a Collector you can build and try in a few minutes.

In a **Go service**, so that values never leave the process:

```go
r, err := redact.New(redact.DefaultPolicy())
log := slog.New(pardaslog.NewHandler(slog.NewTextHandler(os.Stdout, nil), r))

log.Info("kyc failed", "aadhaar", "312345678909", "order_id", "634512345673")
// level=INFO msg="kyc failed" aadhaar=XXXXXXXX8909 order_id=634512345673
```

Both numbers pass the Aadhaar checksum. Only one is an Aadhaar number.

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


## See which service leaks personal data

The processor counts what it removes by service, attribute and kind, so you can fix the leak at its source. The count never holds the value.

```
otelcol_processor_parda_findings{action="mask",key="http.request.body",kind="aadhaar",service="kyc-api"} 1
```

[parda-demo](https://github.com/Kshitiz1403/parda-demo) puts these counts on a Grafana dashboard. Here `kyc-api` stopped logging request bodies at 02:28:

![Grafana chart of leaks stopped per minute for payments-api, kyc-api and bank-gateway. kyc-api's line falls from about 350 to about 100 a minute at 02:28, when it stops logging request bodies.](docs/demo-chart.png)

![Grafana table of where to fix each leak: Aadhaar numbers in bank-gateway's url.query and kyc-api's url.full, and the OTP, Aadhaar number and PAN in kyc-api's http.request.body, each with what Parda did and how often.](docs/demo-table.png)

[The whole dashboard](https://github.com/Kshitiz1403/parda-demo/blob/main/docs/dashboard.png) · [Run the demo](https://github.com/Kshitiz1403/parda-demo) with `docker compose up --build`

## Compared with Presidio and alcatraz

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/compare-dark.png">
  <img src="docs/compare-light.png" alt="Parda, alcatraz, Presidio and plain patterns on the same 32,000 made-up telemetry attributes. Named Aadhaar numbers found: Parda 100%, the others 83%. Named card numbers found: Parda 100%, the others 79 to 80%. Labelled UPI references wrongly flagged: Parda 0%, alcatraz and Presidio 10%, patterns 100%. Unlabelled UPI references wrongly flagged: 10% for all but patterns, which flag 100%. Aadhaar numbers in a field called reference found: Parda 0%, the others 100%. Time per attribute: Parda 0.5 µs, alcatraz 1.7 µs, Presidio 64 µs, patterns 4.9 µs.">
</picture></p>

Each tool read the same 32,000 made-up telemetry attributes. We wrote them, so read this as how the tools differ, not how they would score on your logs. Without a label, Parda does no better than a checksum, and a misleading label such as `reference` hides an Aadhaar number from it. [bench](bench) has every result, the caveats and the commands to repeat it.

## Reference

### What it finds

| Kind | Check | Default action |
| :-- | :-- | :-- |
| `aadhaar` | 12 digits, Verhoeff checksum | mask, keep the last 4 |
| `pan` | shape and holder type (fourth letter) | mask, keep the last 4 |
| `card` | network prefix and length, including RuPay; Luhn checksum | mask, keep the last 4 |
| `jwt` | header decodes to JSON with an `alg` | redact |
| `auth_header` | `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` and `X-Auth-Token` values, and bare bearer and basic credentials | redact |
| `api_key` | AWS, Google, GitHub, GitLab, Slack and Stripe prefixes | redact |

It reads headers the way they turn up in logs: raw dumps, JSON, JSON escaped inside a string, a Go `http.Header` printed with `%v`, logfmt and curl commands.

A label only lowers confidence when it touches the value. In `order placed by 3123 4567 8909` the word next to the number is "by", so "order" can't hide it.


### Packages and installation

| Package | Use it to |
| :-- | :-- |
| [`detect`](detect) | find values in text; returns positions, never the values |
| [`redact`](redact) | apply a policy to text, attributes, structs and maps |
| [`pardaslog`](pardaslog) | redact everything a `slog.Logger` writes |
| [`pardaprocessor`](pardaprocessor) | redact logs and traces in an OpenTelemetry Collector |
| [`synth`](synth) | make fake identifiers with valid checksums for your tests |

The library uses only the standard library, and the processor is a separate module so that it stays that way. Both need Go 1.26 or later. The API is on [pkg.go.dev](https://pkg.go.dev/github.com/Kshitiz1403/parda).

```
go get github.com/Kshitiz1403/parda
```


### Policies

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


### Threat model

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


## Status

The Go library and the Collector processor work, and their API and configuration may still change. The `parda scan` CLI comes next.

## Credits

The Aadhaar and PAN rules started from [Presidio](https://github.com/data-privacy-stack/presidio), and the API key prefixes come from [gitleaks](https://github.com/gitleaks/gitleaks). Both are MIT licensed; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

If you need general PII detection rather than telemetry redaction, look at Presidio (Python) or [alcatraz](https://github.com/hoophq/alcatraz) (Go).

## License

[Apache 2.0](LICENSE)
