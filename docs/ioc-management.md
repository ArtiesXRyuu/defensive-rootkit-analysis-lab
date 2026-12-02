# Part 04 Synthetic IOC management

The synthetic catalog supports one indicator type, `sha256`. Every record requires indicator_id, type, value, confidence, source, created_at, expiry, provenance and synthetic. The catalog has a schema version and its own ID. All records are synthetic and provenance repeats the declared source under the synthetic fixture kind. Identifiers and sources are bounded ASCII labels. Input hashes must contain exactly 64 hexadecimal digits and are normalized to lowercase before duplicate checks. Duplicated IDs and normalized hash values, including conflicting confidence labels, are rejected. The catalog accepts at most 256 indicators and 1 MiB of UTF-8 JSON.

Confidence is a labeling convention with low, medium or high values. It carries no malware probability, detection accuracy or enforcement priority. All timestamps have UTC seconds precision in YYYY-MM-DDTHH:MM:SSZ format. Explicit expiry is required and must be later than creation. The CLI requires an explicit `as_of` time and the active interval is created_at <= as_of < expiry. Future-created and expired records remain absent from active matches.

```text
python -m defensive_lab ioc-validate --record-root <records-root> --catalog ioc-valid.json
python -m defensive_lab ioc-match --record-root <records-root> --manifest current.json --catalog ioc-valid.json --as-of 2026-01-15T00:00:00Z
```

Catalog validation produces a canonical normalized catalog with rows ordered by indicator ID. Matching validates both inputs, compares full SHA-256 values and orders the matches by normalized artifact path. The report contains artifact ID, path, indicator ID and type, digest, confidence, source, evaluation time, explanation and limitations. Unmatched artifacts only contribute to the unmatched count. Invalid input yields a nonzero diagnostic with no success JSON. Exact hash equality is a local synthetic observation. Interpretation does not extend to rootkit, malware or breach diagnosis.

See the [catalog schema](../schemas/ioc.schema.json), [match schema](../schemas/ioc-match.schema.json), [fixture catalogs](../fixtures/manifests/) and [test report](test-report.md#part-04-validation-report). Local sources and output controls follow the [integrity policy](file-integrity.md).
