# Comparison

Runs Parda, [alcatraz](https://github.com/hoophq/alcatraz) v0.23.0, [Presidio](https://github.com/data-privacy-stack/presidio) 2.2.366 and a list of plain patterns over the same 32,000 made-up telemetry attributes. Each has a known answer.

## How far to trust it

- **We wrote the corpus.** It holds the cases Parda was built for, so it shows how the tools differ, not how they would score on your logs. The templates are in [corpus.go](corpus.go).
- It covers Aadhaar numbers, PANs and card numbers, which all four look for. Secrets are left out because the others don't claim to find them.
- The other tools take plain text, so they get `key: value` and see the same field names as Parda.
- Presidio runs without its language model, which only adds context words. A number that passes its checksum already gets the top score.
- "Patterns only" stands for a list of blocked values in the Collector's redaction processor. A better list would do better.
- Parda acts on medium confidence and up, as its default policy does.

## Results

Measured on a Ryzen 5 4600H with Go 1.27.5 and Python 3.12. Parda's time includes looking for secrets.

Sensitive values found (higher is better)

| | Parda | alcatraz | patterns only | Presidio |
| --- | ---: | ---: | ---: | ---: |
| Aadhaar, named | 100.0% | 83.3% | 83.3% | 83.3% |
| Aadhaar, not named | 100.0% | 100.0% | 100.0% | 100.0% |
| Aadhaar in a reference field | 0.0% | 100.0% | 100.0% | 100.0% |
| PAN, named | 100.0% | 50.0% | 50.0% | 100.0% |
| PAN, not named | 100.0% | 100.0% | 100.0% | 100.0% |
| Card, named | 100.0% | 79.0% | 79.5% | 79.0% |
| Card, not named | 100.0% | 78.3% | 77.3% | 78.3% |

Harmless records flagged (lower is better)

| | Parda | alcatraz | patterns only | Presidio |
| --- | ---: | ---: | ---: | ---: |
| UPI reference | 0.0% | 10.0% | 100.0% | 10.0% |
| UPI reference, not named | 10.0% | 10.0% | 100.0% | 10.0% |
| 12-digit order ID | 0.0% | 10.7% | 89.0% | 9.5% |
| 12-digit customer ID | 9.5% | 10.3% | 89.1% | 9.5% |
| 12-digit shipment number | 8.0% | 8.9% | 89.6% | 8.0% |
| 16-digit payment ID | 0.0% | 4.5% | 36.1% | 5.9% |
| 16-digit ledger entry | 3.6% | 4.6% | 31.7% | 5.8% |
| Timestamp | 0.0% | 0.0% | 0.0% | 0.0% |
| Trace ID or UUID | 0.0% | 0.1% | 0.2% | 0.1% |
| Phone number | 5.5% | 5.5% | 50.0% | 5.5% |
| Product code | 37.8% | 100.0% | 100.0% | 37.8% |
| Plain text | 0.0% | 0.0% | 0.0% | 0.0% |

Time per record, one core

| | Parda | alcatraz | patterns only | Presidio |
| --- | ---: | ---: | ---: | ---: |
| | 0.47 µs | 1.71 µs | 4.86 µs | 63.64 µs |

## What it shows

- **Labels are the difference.** Parda leaves labelled UPI references and order IDs alone. Without a label it does no better than any other checksum: about 1 in 10 random 12-digit numbers is still flagged.
- **Labels can also mislead it.** An Aadhaar number in a field called `reference` is missed every time. Set `MinConfidence` to `detect.Low` to catch these, and Parda will flag order IDs as often as the others do.
- **Formats matter.** The others miss URL-encoded spaces, RuPay numbers that start with 81 and Mastercard numbers that start with 2. (Presidio has since added the Mastercard range, but not in 2.2.366.) alcatraz and the patterns miss PANs in lower case.
- **Product codes shaped like a PAN are hard for everyone.** Only the fourth letter can rule one out.

## Run it

```
go run . -write corpus.jsonl
uv run --no-project --python 3.12 --with presidio-analyzer==2.2.366 presidio.py corpus.jsonl > presidio.json
go run . -presidio presidio.json
```

Leave out the second line and the flag to skip Presidio.
