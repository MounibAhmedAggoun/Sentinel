# Changelog

## 0.3.0 - Unreleased

### Added

- GitHub composite Action for repository-at-tag scans, Markdown job output,
  step summaries, JSON reports and exit-code propagation.
- Certificate Transparency name discovery with `--ct`.
- Baseline reports and rule suppressions with `--baseline` and `--suppressions`.
- Custom request User-Agent, redirect limit and DNS server selection.
- JSON configuration files with `--config`, with command-line flags taking precedence.
- Verbose scan diagnostics with `--verbose`.
- TypeDoc API documentation, coverage reporting, schema-drift protection,
  CLI end-to-end tests and the repository security workflow.
- Markdown, HTML, JUnit and SARIF screen output.
- GitHub issue and pull request templates, architecture decision records,
  Husky/lint-staged and commitlint.

- MTA-STS policy file fetching and rules `DNS-016` and `DNS-017`.
- Target-scoped suppression entries (`targets` field).
- Config-relative path resolution for `baseline` and `suppressions`.
- Recording custom User-Agent and DNS server options in reports.
- Dangling counterpart CNAME detection in `HTTP-022` evidence.
- UDP DNSSEC `DS` and `DNSKEY` observation via `dns-packet`.
- Full sanitized CT hostname lists in JUnit and SARIF outputs.
- Applied suppression metadata (`rule`, `reason`, `title`, `expires`,
  `matchedCount`) in JSON reports.
- Scope enforcement (`--scope`) for targets, redirects and counterpart checks.
- Scoped DNS-only subdomain takeover checks via `sentinel recon`.

### Changed

- Report schema advanced to 1.14.
- DNS report errors now include failed MTA-STS, TLS-RPT and wildcard lookups.
- Timeout errors are preserved ahead of later fallback connection errors.
- MTA-STS and TLS-RPT version tags are matched case-sensitively per RFC 8461/8460.
- Transient `crt.sh` failures are retried once.
- The published package release process was prepared for repository changes
  made after 0.2.0.

### Known limitations

- Windows and macOS GitHub Action runners were not verified.
- SARIF code-scanning upload and non-file result display remain unverified.
- The CORS probe requiring a made-up Origin header is not enabled.
