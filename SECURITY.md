# Security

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

## Reporting a vulnerability

Please report it privately through [GitHub security advisories](https://github.com/Kshitiz1403/parda/security/advisories/new), not in a public issue. If Parda lets a value through that it should catch, an ordinary issue is fine, as long as it holds no real personal data.
