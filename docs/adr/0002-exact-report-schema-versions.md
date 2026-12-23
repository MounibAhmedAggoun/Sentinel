# ADR-0002: Exact report schema versions

- **Status:** Accepted with an open compatibility decision
- **Date:** 2026-12-23

## Context

Reports include a schema version and are validated before use. Consumers need
to avoid silently interpreting a report created for incompatible fields.

## Decision

Today, report validation uses an exact schema-version match. Adding report
fields requires a schema bump and synchronized export of
`docs/report.schema.json`. CI detects generated schema drift.

## Consequences

The current behavior prevents an older or newer incompatible report from
passing validation, but forces saved reports and baselines to be reconsidered
after every schema bump.

## Alternatives considered

Accepting multiple schema versions was deferred. Backward/forward compatibility
rules and a migration policy require a separate decision.
