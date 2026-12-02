# ADR-005 — Synthetic fixtures and evidence integrity

## Status

Accepted

## Context

Historical inputs carry privacy and provenance risks.

## Decision

Use synthetic or approved benign fixtures with provenance and expected hashes.

## Alternatives

Live collection or third party sample feeds.

## Rationale

Controlled inputs support repeatable evidence.

## Consequences

Fixture labels and provenance require review.

## Security implications

Reject redirected inputs and record digests when these features are introduced.

## Validation requirements

Check input immutability and positive, negative and malformed cases.
