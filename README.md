<p align="center">
  <img src="docs/hero.png" alt="Parda (पर्दा, curtain): redacts Indian PII and secrets from logs and traces. A stage curtain covers all but the last four digits of an Aadhaar number.">
</p>

<p align="center">
  <a href="https://github.com/Kshitiz1403/parda/actions/workflows/ci.yml"><img src="https://github.com/Kshitiz1403/parda/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pkg.go.dev/github.com/Kshitiz1403/parda"><img src="https://pkg.go.dev/badge/github.com/Kshitiz1403/parda.svg" alt="Go Reference"></a>
</p>

<p align="center">
  <b>Parda reads what a value is called, not only its checksum.</b><br>
  It masks the Aadhaar number and leaves alone the UPI reference that looks just like it.
</p>

<p align="center">
  <a href="#see-it-work">See it work</a> ·
  <a href="#use-it">Use it</a> ·
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#how-it-compares">How it compares</a> ·
  <a href="https://github.com/Kshitiz1403/parda-demo">Demo</a>
</p>

> [!NOTE]
> The Go library and the OpenTelemetry Collector processor work, and their API and configuration may still change. The `parda scan` CLI comes next.

## See it work

![Demo log lines before and after Parda: the Aadhaar number, OTP, PAN, card number and bearer token are redacted, and a UPI reference is left readable. In one test run, 733 of 733 leaked values were stopped, 154 of 154 UPI references stayed readable, and 20 of 20 traces had the Aadhaar number in their URL masked.](docs/before-after.png)

From [parda-demo](https://github.com/Kshitiz1403/parda-demo), a made-up payments company that leaks into its telemetry. Run it with one `docker compose up`.

## What makes it different

![1 in 10 random 12-digit numbers passes the Aadhaar checksum, so Parda also reads the label: a field called aadhaar is masked, and rrn=634512345673 is left alone.](docs/label.png)

## See which service leaks what

Parda counts what it removes, by service and attribute, so you can fix leaks at their source. Here `kyc-api` stopped logging request bodies at 02:28:

![Leaks stopped per minute for three services. kyc-api's line falls from about 350 to about 100 at 02:28.](docs/demo-chart.png)

![A table of leaks by service, attribute and kind. The top rows are Aadhaar numbers in URLs and OTPs in request bodies.](docs/demo-table.png)

[The whole dashboard](https://github.com/Kshitiz1403/parda-demo/blob/main/docs/dashboard.png) · [Run the demo](https://github.com/Kshitiz1403/parda-demo)

## Use it

**In the OpenTelemetry Collector**, for every service at once, in any language:

```yaml
processors:
  parda:
    keys:
      password: redact
      otp: redact
```

[pardaprocessor](pardaprocessor) has the settings and a Collector you can build and try in a few minutes.

**In a Go service**, so that values never leave the process:

```go
r, err := redact.New(redact.DefaultPolicy())
log := slog.New(pardaslog.NewHandler(slog.NewTextHandler(os.Stdout, nil), r))

log.Info("kyc failed", "aadhaar", "312345678909", "order_id", "634512345673")
// level=INFO msg="kyc failed" aadhaar=XXXXXXXX8909 order_id=634512345673
```

Both numbers pass the Aadhaar checksum. Only one is an Aadhaar number.

![Services send OTLP to the OpenTelemetry Collector, where Parda sits between the receiver and the exporter, ahead of the log store. Parda also counts findings by service, key and kind in a metric.](docs/flow.png)

## What it finds

![Six kinds, with examples. Aadhaar, PAN and card numbers, including RuPay, are masked to the last 4. JWTs, auth headers and cookies, and API keys are redacted, and so are fields you name, such as otp.](docs/detects.png)

<details>
<summary>The same, as a table</summary>

| Kind | Check | Default action |
| --- | --- | --- |
| `aadhaar` | 12 digits, Verhoeff checksum | mask, keep the last 4 |
| `pan` | shape and holder type (fourth letter) | mask, keep the last 4 |
| `card` | network prefix and length, including RuPay; Luhn checksum | mask, keep the last 4 |
| `jwt` | header decodes to JSON with an `alg` | redact |
| `auth_header` | `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` and `X-Auth-Token` values, and bare bearer and basic credentials | redact |
| `api_key` | AWS, Google, GitHub, GitLab, Slack and Stripe prefixes | redact |

It reads headers the way they turn up in logs: raw dumps, JSON, JSON escaped inside a string, a Go `http.Header` printed with `%v`, logfmt and curl commands.

</details>

## How it compares

![Parda, alcatraz, Presidio and plain patterns on 32,000 made-up attributes. Parda finds 100% of named Aadhaar and card numbers, against about 80% for the others, and flags none of the labelled UPI references, against 10 to 100%. It misses Aadhaar numbers in a field called reference. It takes 0.5 µs per attribute, against 1.7, 4.9 and 64 µs.](docs/compare.png)

Parda found every named Aadhaar and card number and flagged no labelled UPI reference, but it misses Aadhaar numbers in a field called `reference`. We wrote the test data, so read this as how the tools differ, not how they would score on your logs. [bench](bench) has the full results, the caveats and the commands to repeat it.

## Reference

<details>
<summary><b>Packages</b> and how to install</summary>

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

</details>

<details>
<summary><b>Policies</b>: redact, mask, hash, drop or keep</summary>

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

</details>

<details>
<summary><b>Threat model</b>: what Parda protects against, and what it doesn't</summary>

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

</details>

## Credits

The Aadhaar and PAN rules started from [Presidio](https://github.com/data-privacy-stack/presidio), and the API key prefixes come from [gitleaks](https://github.com/gitleaks/gitleaks). Both are MIT licensed; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

If you need general PII detection rather than telemetry redaction, look at Presidio (Python) or [alcatraz](https://github.com/hoophq/alcatraz) (Go).

## License

[Apache 2.0](LICENSE)
