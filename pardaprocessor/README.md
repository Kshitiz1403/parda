# Parda processor

An OpenTelemetry Collector processor that redacts Indian PII and secrets in logs and traces before they are exported. What it finds and how it decides is in the [main README](../README.md).

Signals: logs, traces. Stability: alpha. Built against Collector v0.167.0.

## Try it

You need Go 1.26 or later.

```
git clone https://github.com/Kshitiz1403/parda && cd parda/collector
go run go.opentelemetry.io/collector/cmd/builder@v0.167.0 --config builder.yaml
./build/parda-collector --config config.yaml
```

Then send it the sample telemetry from another terminal in the same directory, and read what comes out:

```
curl -H 'Content-Type: application/json' -d @testdata/logs.json localhost:4318/v1/logs
cat redacted.jsonl
```

To add it to a Collector you already build, copy the `pardaprocessor` and `replaces` entries from [builder.yaml](../collector/builder.yaml).

## Configuration

With no settings, it masks Aadhaar numbers, PANs and card numbers and redacts everything else it finds.

```yaml
processors:
  parda:
    actions:            # by kind: aadhaar, pan, card, jwt, auth_header, api_key
      pan: hash
      api_key: drop
    keys:               # by name, whatever the value is
      password: redact
      otp: redact
      merchant_id: keep
    min_confidence: medium
    hash_key: ${env:PARDA_HASH_KEY}
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `actions` | `mask` for `aadhaar`, `pan` and `card`; `redact` for the rest | `redact`, `mask`, `hash`, `drop` or `keep`, for each kind |
| `keys` | none | The same actions for the whole value of an attribute, or of a field inside text such as `{"otp":"482113"}`. Matches the full name or the part after its last dot, ignoring case |
| `min_confidence` | `medium` | `low` also acts on numbers labelled as something else, such as order IDs |
| `hash_key` | none | The secret for `hash`, 32 bytes or more |

A mistake in the policy stops the Collector from starting.

Put `parda` first in the pipeline, right after `memory_limiter`, so that no other processor sees or logs the original values.

## What it reads

- **Everywhere:** resource and scope attributes.
- **Logs:** attributes, the body (text or structured) and the event name.
- **Traces:** span names, attributes, status messages, events and links.
- Maps and lists at any depth, numbers, byte values and attribute keys.

It doesn't read trace state, severity text, scope names or metrics.

`drop` removes the log record or span the value is in. Dropping a span leaves its children without a parent.

## Metric

`otelcol_processor_parda_findings` counts what was found, so you can see which service leaks what:

```
otelcol_processor_parda_findings{action="mask",key="http.request.body",kind="aadhaar",service="kyc-api"} 1
```

It never holds a value, and a key that contains one is redacted too. To see what a policy would find before it changes anything, set every action to `keep`.
