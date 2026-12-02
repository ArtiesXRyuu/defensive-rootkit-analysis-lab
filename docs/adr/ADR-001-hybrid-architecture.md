# ADR-001 — Hybrid C++ and Python architecture

## Status

Accepted

## Context

The laboratory needs file metadata and orchestration.

## Decision

Use a C++17 CLI and a Python package with a process boundary.

## Alternatives

C++ only or Python only.

## Rationale

Preserve systems programming practice and keep evidence presentation in Python.

## Consequences

Two toolchains require coordinated releases.

## Security implications

Use fixed arguments and bound future subprocess execution.

## Validation requirements

Smoke test both CLIs and validate integration when added.
