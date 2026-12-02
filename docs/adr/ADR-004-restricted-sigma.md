# ADR-004 — Restricted Sigma rule support

## Status

Accepted for the Part 06 Windows CPython 3.12 environment.

## Decision

Use pySigma 2.2.0 to parse the safe YAML mapping and postprocess its condition against the selections. Translate only supported pySigma condition types into equality and Boolean nodes. Apply the resulting predicate to a single eligible Part 05 normalized observation. Keep absent or null data indeterminate unless the Boolean outcome is determined by the other operands.

## Consequences

Preserve rule and event identities and reject unrecognized fields, operators, modifiers, sources and structural features. A local evaluator avoids exposing fixture data to an external service. Independently test the version-specific pySigma tree and expected event outcomes. The [rule guide](../rule-support.md) describes supported semantics and the [dependency record](../dependencies.md) identifies the tested binding and platform.
