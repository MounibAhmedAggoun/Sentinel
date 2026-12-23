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

### Changed

- Report schema advanced to 1.8.
- The published package release process was prepared for repository changes
  made after 0.2.0.

### Known limitations

- Windows and macOS GitHub Action runners were not verified.
- SARIF code-scanning upload and non-file result display remain unverified.
- The CORS probe requiring a made-up Origin header is not enabled.
