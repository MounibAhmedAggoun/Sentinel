# Threat Model

## Scope

This threat model covers the Sentinel CLI and scanner/core libraries: targets,
DNS/HTTP/TCP/TLS modules, configuration and suppression files, report
generation, Certificate Transparency requests and GitHub Action execution.

## Assets

- Authorization to scan a target
- Availability and trust of the target and operator network
- Report integrity and confidential operator/suppression context
- Repository and CI credentials
- Third-party availability, especially crt.sh
- Sentinel's SSRF and target-validation guarantees

## Trust boundaries

1. CLI/config inputs and environment variables are operator-controlled.
2. Target DNS answers and HTTP/TLS endpoints are untrusted.
3. Certificate Transparency responses are a third-party external source.
4. Generated reports leave the process and may be consumed by other tools.
5. GitHub Actions runners execute repository code and receive supplied inputs.

## Data flow

The CLI validates a target, net-guard resolves and checks addresses, scanner
modules reuse or re-check addresses, findings are filtered and reports are
rendered. Config and suppression files are read locally. Only the opt-in
Certificate Transparency request sends the domain name to crt.sh.

## STRIDE

| Threat                 | Example                                                              | Mitigation                                                                    | Residual risk                                                             |
| ---------------------- | -------------------------------------------------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Spoofing               | A hostile DNS answer redirects or misidentifies a target             | Resolve once where possible, validate addresses and re-check redirect targets | DNS rebinding and resolver inconsistencies still need monitoring          |
| Tampering              | Config/report input changes scan behavior or output                  | Strict schemas, validation and generated schema checks                        | Local operator compromise remains out of scope                            |
| Repudiation            | Scan activity lacks attributable context                             | GitHub logs and CLI logs; operator should retain authorization records        | Sentinel does not provide an audit identity service                       |
| Information disclosure | Scanned text or reports expose secrets/private data                  | Sanitize/escape output, redact URL queries and avoid cookie values            | Operator-added config/report data may contain secrets                     |
| Denial of service      | Slow/untrusted targets exhaust resources or run indefinitely         | Global deadline, request timeout and concurrency/port limits                  | Target behavior and DNS availability can still consume expected resources |
| Elevation of privilege | Private-address SSRF or config escape hatch reaches internal systems | Shape validation, net-guard, private-range policy and no config allow-private | Link-local/block policy depends on address classification correctness     |

## Scanner-specific concerns

### SSRF and DNS rebinding

The target is resolved and validated before modules connect. Modules reuse the
validated addresses for the target; redirects and other hosts are resolved and
checked again. Private addresses require `--allow-private` on the command line;
config files cannot enable it and link-local addresses remain blocked.

### Hostile server output

Server text is untrusted. Terminal output is sanitized, Markdown and HTML output
are escaped, and report fields are schema/allowlist constrained where possible.
Timeouts and failed lookups are not interpreted as "not observed".

### Config and suppressions

Both file types have strict schemas and limits. Paths and report contents should
be treated as operator-controlled data; local file compromise can affect scan
inputs and output filtering.

### crt.sh

`--ct` is opt-in and sends the scanned domain name to crt.sh. Reliability,
timeouts, response-size/name caps and third-party trust are residual risks
documented elsewhere.

## Residual risks

- New targets require explicit authorization and are not to be added without review.
- Certificate-chain trust and public scan observations have known limits.
- GitHub Action runner support beyond verified Linux behavior is not established.
- This model should be reviewed for each new network source or report consumer.
