# ADR-0003: Composite GitHub Action

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

GitHub Actions users need to run Sentinel from a repository tag, while Docker
actions have workspace and root-user constraints and published packages may lag
the repository.

## Decision

The repository exposes a composite Action at `action.yml`. It builds the
repository code at the invoked ref with pinned setup-node metadata and runs
the built CLI. Action inputs are environment variables and shell-array
arguments; `--allow-private` is not an Action input.

## Consequences

This supports repository-at-tag behavior and avoids package lag, but rebuilds
the monorepo on every run and is currently limited to runners where Linux
composite behavior has been verified.

## Alternatives considered

A Docker Action was rejected because Docker actions require root and a Docker
image `USER` instruction breaks workspace access. Using the published npm
package was rejected because the published release can lag repository changes.
