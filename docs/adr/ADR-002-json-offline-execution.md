# ADR-002 — Versioned JSON contracts and offline execution

## Status

Accepted; contracts are draft

## Context

Portable results must preserve provenance.

## Decision

Use UTF-8 versioned JSON under ordinary user permissions with offline execution.

## Alternatives

Binary protocol or direct bindings.

## Rationale

JSON is easy to inspect and supports repeatable fixtures.

## Consequences

Schemas need version-aware tests.

## Security implications

Treat inputs as data and separate diagnostics from machine output.

## Validation requirements

Check syntax now and add schema and cross-version validation.
