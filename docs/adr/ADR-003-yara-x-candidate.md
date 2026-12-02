# ADR-003 — YARA-X as primary file detection engine

## Status

Accepted for the Part 06 Windows CPython 3.12 environment.

## Decision

Use YARA-X 1.25.0 through its Python binding. The Windows x64 wheel was verified and hash-locked. The actual API compiled the three reviewed classroom rules, scanned the golden inputs, enforced the scanner deadline and capped pattern matches. A fixed worker adds a wall-time deadline that also covers compilation. Pass the bytes already read through the native fixture boundary and return only rule and evidence references.

## Alternatives and limitations

Classic YARA remains an unused fallback candidate. Keep this release verification scoped to Windows. Linux needs an independently resolved lock and runtime evidence. See [dependency verification](../dependencies.md) and [local rule support](../rule-support.md).
