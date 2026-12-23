# ADR-0001: SSRF-safe target resolution

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

Sentinel performs outbound network requests and must not be usable as an SSRF
tool against private or link-local destinations.

## Decision

Every target passes shape validation and net-guard address validation.
Hostnames are resolved and every returned address is checked; validated IPs are
reused by modules instead of resolving the hostname again. Private ranges can
be enabled only by the command-line `--allow-private` option; link-local
addresses remain blocked.

## Consequences

This makes DNS rebinding and accidental private-network scans harder, but
does not replace authorization, per-request policy or operator judgment.

## Alternatives considered

Allowing private ranges in config was rejected because that weakens the safety
boundary of configuration files. Automatic repeated DNS resolution was
rejected because validation and connection resolution could observe different
addresses.
