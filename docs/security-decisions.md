# Security Decisions

A running log. Add an entry whenever a security-relevant choice is made.

## GitHub Action (N-12)

- **Decision:** Sentinel provides a composite Action that checks out as normal,
  builds the repository code at the invoked ref, and runs the built CLI. The
  Action does not download the published npm package, because published
  releases can lag behind repository changes.
- **Inputs:** Action inputs are passed to the shell as environment variables,
  collected in a bash array, and placed before `--` and the target. The
  `allow-private` escape hatch is intentionally not exposed.
- **Limits:** Windows and macOS runners were not tested. The Action builds the
  whole monorepo for every run, and its public target self-test is manual.
- **Known gap:** SARIF code-scanning upload and non-file SARIF location display
  remain to be tested before that optional follow-up is enabled.

## API documentation (N-13)

- **Decision:** TypeDoc generates the public API reference from the exported
  entry points of `core/src/index.ts` and `scanner/src/index.ts`. Generated
  output is under `docs/api/` and is not committed.
- **Why:** Source exports are the public API boundary, and CI can verify that
  pages build without warnings and that generated local links resolve.
- **Known gap:** The public API surface still needs an explicit decision about
  what should remain supported; all exports of the two entry points are the
  starting point for that review.

## Coverage reporting (Engineering quality)

- **Decision:** Vitest/V8 coverage runs in CI on Node 24 and reports text,
  JSON summary, and LCOV output. Coverage includes core, scanner, and CLI
  source while excluding test files.
- **Badge:** The README badge records the verified local line coverage;
  regenerate it with `npm run test:coverage` when coverage changes.

## Report schema drift (Engineering quality)

- **Decision:** CI regenerates `docs/report.schema.json` on Node 24 and fails
  if the exported JSON differs from the committed file.
- **Why:** A report schema change must be deliberate and exported in the same
  change, so consumers do not receive stale schema documentation.
- **Local check:** `npm run check:schema` regenerates and verifies the
  committed schema.

## CLI end-to-end tests (Engineering quality)

- **Decision:** CLI end-to-end tests build the CLI bundle and run it in a child
  process against real loopback HTTP and UDP DNS servers.
- **Why:** Unit and module integration tests do not prove that the built
  executable, flag parsing, output paths, baseline, suppressions, config, and
  exit codes work together.
- **Limits:** Local HTTP ports are selected from Sentinel's fixed allowed port
  list, and loopback scans require `--allow-private`, which is command-line
  only.

## Security workflow (Engineering quality)

- **Decision:** The repository security workflow runs on pull requests, pushes
  to `main`, a weekly schedule, and manual dispatch. It uses pinned checkout
  and Node setup actions, then performs a locked install, production dependency
  audit, lint, tests, and CLI build.
- **Why:** These checks provide repeatable supply-chain and code-quality signals
  without relying on unverified third-party action pins or permissions beyond
  repository reads.

## Git hooks and commit messages (Engineering quality)

- **Decision:** Husky runs lint-staged on staged files before commits and
  commitlint on commit messages. lint-staged formats staged JSON, YAML and
  Markdown files and runs ESLint plus Prettier on staged JavaScript/TypeScript
  files.
- **Why:** Repository checks should also protect the local and VS Code commit
  flows, not only CI.

## GitHub issue and pull request templates (Engineering quality)

- **Decision:** Pull requests use a single required review template covering
  tests, authorization, security boundaries, generated files and security
  decisions. Bug reports and feature requests use structured issue forms.
- **Why:** Consistent submissions should make authorization, safety,
  reproducibility and documentation expectations explicit before review.

## Rule registry (Engineering quality)

- **Decision:** `RULE_REGISTRY` joins catalog metadata and rule documentation
  by rule ID for runtime lookup. Catalog, stable IDs and documentation remain
  independently checked for completeness.
- **Why:** A central registered view prevents consumers from reconstructing
  rule metadata/documentation relationships and fails immediately when a
  catalog entry lacks documentation.

## Verbose logging (Engineering quality)

- **Decision:** `--verbose` raises the CLI logger to debug level and emits
  additional scan-option and module phase messages on stderr.
- **Why:** Operators need extra diagnostics without changing normal terminal
  report output or default log detail.

## Release 0.3.0 (Phase 4)

- **Decision:** The next release version is 0.3.0. Published CLI metadata,
  workspace metadata and lockfile state should match that version before a tag
  is created.
- **Why:** Everything added after 0.2.0 is unpublished, including later rules,
  report schema 1.8 and new flags.
- **Release gate:** Publishing remains a separate operational step. The release
  workflow requires a `v0.3.0` tag, matching CLI package version and trusted
  publishing configuration to be valid before npm publication.

## Phase 7 DNS report errors

- **Decision:** Report errors include failed MTA-STS and TLS-RPT TXT lookups
  and failed wildcard A/AAAA probes. NXDOMAIN and NODATA remain normal DNS
  absence answers and are not reported as scan errors.

## Phase 7 request errors

- **Decision:** When all fallback addresses fail for a request, Sentinel keeps
  a timeout error ahead of a later connection failure. Otherwise the first
  structured request error encountered is retained.
- **Why:** A later IPv6 ENETUNREACH result can otherwise hide a real timeout
  from an earlier address.

## Phase 7 MTA-STS and TLS-RPT parsing

- **Decision:** MTA-STS `STSv1` and TLS-RPT `TLSRPTv1` version tags are matched
  exactly and case-sensitively, following RFC 8461 and RFC 8460 ABNF.

## Phase 7 MTA-STS policy files

- **Decision:** When a usable MTA-STS TXT record is observed, Sentinel requests
  `https://mta-sts.<domain>/.well-known/mta-sts.txt`, reads at most 64 KB,
  and records mode, maximum age and MX patterns in report schema 1.9.
- **Limits:** Policy fetch and parser behavior has unit coverage; a live,
  healthy MTA-STS policy host was not available for a real end-to-end check
  in this change.

## Phase 7 Certificate Transparency retries

- **Decision:** crt.sh requests are attempted twice for timeout, connection
  failure or 502/503/504 responses. The existing 30-second timeout and 8 MB
  body cap remain in place. JUnit and SARIF outputs now include the full list
  of observed, sanitized CT hostnames (in a non-failing JUnit testcase and in
  SARIF `runs[0].properties.certificateTransparency`).
- **Limits:** A second Certificate Transparency source is not implemented
  pending the roadmap decision. Live crt.sh reliability was not re-confirmed
  in this change.

## Phase 7 suppression targets

- **Decision:** Suppression entries may include an optional `targets` array.
  An entry with targets applies only to matching hostnames; entries without
  targets remain global. Report schema 1.14 records matched suppressions
  (rule, reason, optional title and expiry, and matched count) in
  `suppressions` while keeping all findings in `findings`.
- **Limits:** Target matching is not stored in `suppressions` report entries,
  and unused/expired entries are still logged rather than written to reports.

## Phase 7 config and report options

- **Decision:** Baseline and suppression paths in JSON config files resolve
  relative to the config file. Report schema 1.10 records custom User-Agent
  and custom DNS server options.
- **Limits:** The existing exact report-schema compatibility decision is not
  changed. Optional report fields should be reviewed during that decision.

## Phase 7 dangling counterpart CNAME

- **Decision:** Counterpart checks use `resolveCname` and address lookups to
  detect CNAME targets that have no A or AAAA answer. Dangling targets are
  included in HTTP-022 evidence and report schema 1.12.
- **Limits:** This uses the process/system resolver rather than Sentinel's
  optional `--dns-server` list, and DNSSEC remains undecided.

## Phase 7 DNSSEC observation

- **Decision:** Sentinel uses `dns-packet` for UDP DS and DNSKEY observations.
  The report records returned records and resolver AD status, but this is not
  chain validation or a claim that DNSSEC is correctly deployed.
- **Limits:** DNSSEC cryptographic chain validation, RRSIG/NSEC processing and
  DNS-over-TCP fallback are not implemented.

## Phase 6 scope enforcement (`--scope`)

- **Decision:** `--scope <file>` reads a strict JSON allowlist/denylist
  (`{"include": [...], "exclude"?: [...]}`) of exact hostnames, IP addresses,
  and leading `*.` wildcards requiring at least two labels after `*.`.
  `exclude` always wins over `include`. Out-of-scope targets stop with exit
  code 2 before any DNS or network activity, and out-of-scope redirect or
  counterpart hosts are refused inside `resolveOnce`.
- **Why:** Bug-bounty and authorized assessments require a hard guardrail so
  neither typos nor cross-host redirects can cause Sentinel to contact hosts
  outside an engagement's written scope.
- **Limits:** Wildcard patterns match subdomains only (not the apex). The
  opt-in `--ct` request to `crt.sh` is exempt because it explicitly queries a
  third-party Certificate Transparency log rather than scanning target hosts.
  Scope files may also be set in `--config` and resolve relative to it.

## Phase 6 scoped subdomain takeover checks (`sentinel recon`)

- **Decision:** `sentinel recon` takes an earlier `--ct` JSON report via
  `--from-report` and a mandatory `--scope` file. Wildcards are dropped,
  duplicates are removed, and only in-scope hostnames are queried with DNS
  (`resolveCname`, `resolve4`, `resolve6`). Dangling CNAME targets are matched
  against a curated hosted-service suffix list (`TAKEOVER_PROVIDERS`).
- **Why:** Reusing saved CT reports avoids extra third-party `crt.sh` traffic
  and enforcing `--scope` guarantees out-of-scope subdomains are never queried.
  Findings stay strictly observational and never claim a host is claimable or
  vulnerable.
- **Limits:** Only DNS CNAME/A/AAAA checks run (no HTTP takeover body
  fingerprinting, and no direct active subdomain brute-forcing). Transient DNS
  errors are reported separately and never counted as dangling.

## Template

- **Date:**
- **Decision:**
- **Why:**
- **Alternatives considered:**

## Target validation and net-guard (Phase 1)

- **Decision:** Every target passes two checks before any network activity.
  First, a shape check (zod): it must be a plain hostname or IP, so URLs,
  paths, ports, shell characters, and numeric IP forms like `2130706433` are
  rejected. Second, net-guard resolves the name and rejects the target if
  any resolved IP is private, loopback, link-local, or reserved (IPv4 and
  IPv6, including IPv4-mapped IPv6).
- **Why:** The scanner makes outbound connections, so it could be abused to
  probe internal networks or cloud metadata (SSRF).
- **`--allow-private`:** Off by default and for local testing only. It
  unlocks private and loopback addresses, but link-local addresses such as
  `169.254.169.254` stay blocked always.
- **Alternatives considered:** Allowing IPs on a per-request basis. Rejected
  because a single flag is easier to audit.
- **Known gap:** net-guard returns the validated IPs, but later modules must
  connect to those IPs and not look the name up again. This prevents DNS
  rebinding and is enforced in Phase 3 (HTTP).

## HTTP module (Phase 3)

- **Decision:** The HTTP module connects only to an IP that net-guard has
  already validated. A custom `lookup` on the request always returns that IP,
  so the hostname is never resolved a second time.
- **Why:** Resolving twice allows DNS rebinding. A hostname could resolve to a
  public IP during validation and to an internal IP when connecting.
- **Redirects:** Followed manually, up to 5 hops. net-guard runs on every hop,
  so a redirect to an internal address (for example `169.254.169.254`) is
  blocked. Only `http:` and `https:` are followed.
- **Body size:** The response body is never downloaded. The connection is
  closed as soon as the status and headers arrive, which also caps memory use.
- **Timeout:** A hard timeout covers the whole request (10 seconds by default).
- **Cookies:** Only the name and the Secure, HttpOnly, and SameSite flags are
  recorded. Cookie values are never stored, because they may be session
  secrets.
- **TLS errors:** Certificate errors are reported as `TLS_ERROR` and are never
  bypassed by the HTTP client. Reading certificate details from invalid
  certificates is the TLS module's job (Phase 5).
- **Alternatives considered:** Following redirects automatically with the HTTP
  library. Rejected because it would skip the per-hop net-guard check.
- **Known gap:** Only the first resolved IP is used, with no fallback to the
  others. Acceptable for v1.

## TCP module (Phase 4)

- **Decision:** Port checks connect only to an IP that net-guard has already
  validated. The check connects, notes the result, and closes. No data is sent
  or read, so no banners or service details are collected.
- **Port allowlist:** Users can only request ports from a fixed allowlist
  (the 9 defaults plus a few common service ports). Anything else is rejected
  before any connection is made.
- **Why:** Without an allowlist, Sentinel would be a general-purpose port
  scanner that anyone could aim at arbitrary ports.
- **Limits:** At most 5 connections run at once, with a 3 second timeout per
  port. This keeps scans gentle on the target.
- **States:** `open`, `closed` (connection refused), `timeout` (no answer,
  often a firewall), and `error` (anything else).
- **Open ports are informational:** An open port is not a vulnerability. The
  finding engine (Phase 6) will report open ports as informational only, and
  only raise severity when there is supporting context.
- **Alternatives considered:** Allowing any port from 1 to 65535. Rejected
  because it turns the tool into an unrestricted scanner, which is out of
  scope for v1.
- **Known gap:** Only the first resolved IP is checked, as in the HTTP module.

## TLS module (Phase 5)

- **Decision:** The TLS module connects with `rejectUnauthorized: false`. This
  is the only place in Sentinel where certificate verification is turned off,
  and it is for observation only.
- **Why:** With verification on, an expired, self-signed, or mismatched
  certificate makes the handshake fail, so there is nothing left to read or
  report. Those are exactly the cases the scanner exists to find.
- **What keeps this safe:**
  - No data is sent after the handshake. The connection is closed as soon as
    the certificate has been read, so nothing sensitive can be sent to an
    unverified server.
  - Validity is computed separately (expiry, self-signed, hostname match) and
    reported in an `analysis` block. A failed check becomes a finding in
    Phase 6, never a silent pass.
  - The connection goes only to the IP net-guard already validated, so a
    hostname is never resolved a second time.
- **The HTTP module is different:** It does not bypass certificate checks.
  A bad certificate there is reported as `TLS_ERROR`. Only this module is
  allowed to observe invalid certificates.
- **Self-signed detection:** A certificate is treated as self-signed when its
  subject and issuer are identical. This does not verify the signature, so it
  is a heuristic.
- **Hostname matching:** Uses Node's `checkServerIdentity`, which handles
  wildcards and IP addresses correctly. Not hand-written.
- **Expiry thresholds:** This module only reports `daysUntilExpiry`. The 30,
  14, and 7 day thresholds and their severities are applied by the finding
  engine in Phase 6.
- **Alternatives considered:** Connecting with verification on and parsing the
  error code. Rejected because the certificate details would be unavailable
  exactly when they matter most.
- **Known gaps:** Only the leaf certificate is analyzed, not the full chain.
  Only port 443 is checked by default, and only the first resolved IP is used.

## Finding engine (Phase 6)

- **Decision:** Findings are produced by pure functions. A rule takes a scan
  result and returns a list of findings, with no network access and no side
  effects. The same scan always gives the same findings in the same order.
- **Why:** Pure rules are easy to test, easy to audit, and cannot be abused to
  make extra connections.
- **Evidence-based wording:** Findings say "observed" or "not observed", never
  "vulnerable". The scanner sees configuration, not exploitability, so a
  finding describes what was seen and why it may matter.
- **Every finding has evidence and remediation.** The tests enforce this.
- **No guessing on failures:** When a check failed (timeout, DNS error,
  blocked target), the matching rules produce nothing. A failed lookup is not
  treated as proof that a record or header is missing.
- **Open ports are informational only.** An open port alone is not a
  weakness, so it is never rated above informational.
- **Severity:** Expired certificate and 7 days or less to expiry are high.
  14 days or less is medium and 30 days or less is low. Missing headers and
  cookie flags are low. Self-signed and hostname mismatch are medium.
- **Untrusted data:** Header values and certificate fields come from the
  target and may contain hostile text. Stored evidence is length-capped, and
  values are kept as plain data. The dashboard must render evidence as text,
  never as HTML (Phase 12).
- **Stable IDs:** Rule IDs live in one registry and are never reused or
  renumbered. A test checks for duplicates.
- **CLI exit code:** `1` when any finding is low or higher, `0` otherwise.
  Informational findings do not change the exit code.
- **Alternatives considered:** A scoring system that rolls findings into one
  grade. Rejected for v1 because a single number hides the evidence.
- **Known gaps:** Header checks are presence checks, not quality checks. For
  example, a weak CSP counts as present. The finding engine is also not yet
  covered by tests against real-world responses.

## Reports and CLI output (Phase 7)

- **Decision:** Reports have an explicit `schemaVersion` and are validated
  against a zod schema before they are returned or written. Sentinel cannot
  write a report that breaks its own format.
- **No secrets in reports:** Raw `Set-Cookie` values can be live session
  tokens. The report builder replaces them with `name=[redacted]`. Cookie
  flags are kept separately. Tests check that no cookie value appears.
- **Report files are private:** Files are written with mode `600` (owner read
  and write only) and via a temporary file and rename, so a crash cannot leave
  a half-written report.
- **Terminal output is sanitized:** Header values, certificate fields, and
  other text from the target can contain terminal escape sequences or
  newlines. The formatter replaces control characters before printing, so a
  hostile server cannot rewrite or fake what the terminal shows.
- **Failed checks are not findings:** A check that did not complete (timeout,
  blocked target) goes in the report's `errors` list. Findings describe the
  target, and errors describe the scan.
- **`validate` command:** Reads a report with a 10 MB size cap and returns
  structured errors instead of throwing. Report files are treated as
  untrusted input.
- **Published schema:** `docs/report.schema.json` is generated from the zod
  schema, so other tools can validate reports without our code.
- **Alternatives considered:** Storing cookie values hashed. Rejected because
  names and flags are all the rules need, and not storing values is simpler to
  reason about.
- **Known gaps:** Other headers (for example `Authorization` echoed back by a
  misconfigured server) are not redacted. Report files are not encrypted at
  rest.

## Legacy TLS protocol detection (F-06)

- **Decision:** After the main TLS connection succeeds, an optional probe
  (`--probe-legacy-tls`) makes a few extra handshakes, each pinned to exactly
  one protocol version (TLSv1, TLSv1.1, TLSv1.3), to see which ones a server
  still accepts. This is off by default since it adds real network activity
  and scan time beyond what a normal scan needs.
- **Why:** Node 24's default minimum TLS version is 1.2, so a server that
  only speaks TLS 1.0/1.1 fails the ordinary handshake entirely and looked
  like `CONNECTION_FAILED` - indistinguishable from an unreachable host. The
  probe turns that into a real, explained finding.
- **OpenSSL security level:** Modern OpenSSL refuses TLS 1.0/1.1 handshakes
  at its default security level, regardless of what the server supports.
  The probe sets `ciphers: 'DEFAULT@SECLEVEL=0'` only for those two legacy
  probes, so this scanning machine's own OpenSSL build doesn't become the
  limiting factor.
- **Known caveat:** On some systems, OpenSSL may be compiled without legacy
  protocol support at all, even with `SECLEVEL=0`. In that case the probe
  would report a legacy version as "not accepted" when the real answer is
  "could not test from this machine." This was verified to work correctly
  on the development machine (Arch Linux), but is not guaranteed on every
  deployment target. A future version could detect and report this
  distinction explicitly.

## Header allowlist and URL redaction (F-04)

- **Decision:** Reports only keep response headers on an explicit allowlist
  (server, x-powered-by, via, content-type, cache-control, the standard
  security headers, location, alt-svc). Everything else is dropped entirely,
  not just the ones known to be risky.
- **Why:** A misconfigured server could echo back anything in a custom
  header - a debug token, an internal value - and a denylist can only block
  names someone thought of in advance. An allowlist can't leak what it
  never collects.
- **URLs are redacted too:** `startUrl`, `finalUrl`, each hop's `url`, and
  the `Location` header's value (since it is itself a URL) all have their
  query string replaced with `?[redacted]`. Query strings can carry secrets
  - OAuth callback tokens, signed URLs - that the path and origin don't.
- **Known gap:** The allowlist is fixed at the module level for now. A
  future version could let it be extended per-scan, since some
  deployments may want to allow additional headers for their own analysis.

## Open-port severity table (F-09)

- **Decision:** Most open ports stay informational, as before. A small table
  of sensitive ports (Telnet, RDP, and common database/data-store ports -
  MySQL, PostgreSQL, Redis, MongoDB) now get their own finding at low or
  medium severity instead, since these are more commonly meant to stay on a
  private network.
- **Why:** An open port is never proof of a vulnerability, but some services
  are reachable from the internet far less often than others by design, and
  that distinction is worth surfacing more than a flat "informational" for
  everything.
- **Wording stays observational:** findings say the port "accepted a TCP
  connection" and "is reachable from the scanning host", never that the
  service is vulnerable, misconfigured, or has been accessed. SSH stays
  informational despite also being an administrative port, since it is
  commonly and intentionally internet-facing.
- **Proof:** besides fixture-based unit tests for the severity table, a real
  integration test opens a genuine local TCP listener and runs it through
  the real `scanPorts` and `tcpRules` pipeline, confirming the finding is
  produced by actual socket activity, not only hand-built test data.
- **Known gap:** the table is a fixed, small list. A future version could
  let a user mark specific ports as expected/accepted for their own
  environment (an `expectedOpenPorts` setting), so a legitimately
  internet-facing database doesn't need to be re-explained on every scan.

## Resolve once, reuse everywhere (F-07)

- **Decision:** The CLI resolves the target once through net-guard and passes
  that validated result to the HTTP, TCP, and TLS modules. Before this, each
  module resolved the name again on its own, so a host with several IPs could
  be scanned at different addresses by different modules.
- **Why:** One scan should describe one set of validated IPs. Fewer lookups
  also means fewer chances for DNS answers to change mid-scan.
- **Redirects:** The reuse applies only when the host is the scanned target.
  A redirect to any other host is still resolved and checked by net-guard on
  that hop, so the per-hop SSRF protection is unchanged.
- **Alternatives considered:** Changing each module to take pre-resolved IPs.
  Rejected because every module already accepts an injectable `resolve`
  function, so the CLI can supply the stored result without changing module
  code.
- **Known gap:** Modules still use only the first resolved IP. Scanning every
  IP of a multi-IP host is not done yet.

## Rule quality depth (F-08)

- **Decision:** Four rules now judge the quality of what was observed, not just
  whether it was present. Each is a separate finding with its own stable ID:
  - HSTS with a missing, zero, or short `max-age` (under 180 days).
  - CSP with weak script sources: `'unsafe-inline'`, `'unsafe-eval'`, or a
    bare `*` in `script-src` (or `default-src` when `script-src` is absent).
  - SPF without an enforcing policy: ending in `?all`, or having no `all` and
    no `redirect=`.
  - Cookies with `SameSite=None` but without `Secure`.
- **Why:** A weak header or record counts as present under a presence check,
  which hides real configuration problems.
- **CSP details:** The first occurrence of a duplicated directive wins, as in
  the CSP spec. `'unsafe-inline'` is not flagged when a nonce, hash, or
  `'strict-dynamic'` is present, since browsers ignore it then.
  `'unsafe-eval'` is flagged either way.
- **Wording stays observational:** Findings say what was observed and why it
  may matter, never that the site is vulnerable. All four are low severity.
- **Existing rules unchanged:** The "missing" rules and their IDs are
  untouched. Weakness is reported as an additional finding.
- **Added later in F-08:** More rules were added, each with its own stable ID.
  - HSTS without `includeSubDomains` or without `preload` (informational,
    judged only when `max-age` is already at least 180 days).
  - CSP without `object-src` (when `default-src` is absent too) or without
    `base-uri` (informational).
  - More than one SPF record, and an SPF record with more than 10 lookup
    mechanisms.
  - DMARC without `rua`, with `pct` below 100 on an enforcing policy, and with
    an `sp` weaker than `p`.
  - Cookies named `__Secure-` without `Secure`, and `__Host-` cookies that
    lack `Secure` or `Path=/`, or set a `Domain`.
- **Cookie fields and schema 1.1:** The cookie prefix checks needed two new
  facts, so each cookie in the report now has `pathIsRoot` and `hasDomain`.
  They are booleans on purpose: the `Path` and `Domain` text comes from the
  target and no rule needs it, so it is never stored. This changes the report
  format, so `schemaVersion` went from `1.0` to `1.1`.
- **Known limit of the version bump:** The schema version is an exact match,
  so a report saved with `1.0` no longer passes `sentinel validate` on a build
  that writes `1.1`. Accepting both versions would be separate work and has
  not been done.
- **Known gaps:** The SPF lookup count only covers the terms written in the
  record Sentinel fetched. Included and redirected records are not followed,
  so the real total can be higher. The DMARC tag rules read the raw record
  text and do not check each subdomain separately.

## SSRF corpus, property tests and mutation testing (S-01)

- **Decision:** The net-guard is tested in three layers, each answering a
  different question.
  - **Corpus** (`core/src/ssrf-corpus.test.ts`, `resolve-target.real-dns.test.ts`):
    a table of known bypass attempts, run against the real `checkIp` and
    `resolveTarget` with no mocks. It covers numeric forms (`2130706433`,
    `0x7f000001`, `0177.0.0.1`, `127.1`), IPv6 forms (mapped, NAT64, 6to4, zone
    ids), special IPv4 ranges (CGNAT, link-local metadata, test nets,
    multicast, broadcast), and non-IP input such as `localhost.`. Add a row
    whenever a new trick is found.
  - **Property tests** (`core/src/ssrf-properties.test.ts`): fast-check
    generates random addresses inside every blocked range, each as dotted IPv4
    and as IPv4-mapped IPv6 in dotted and hex form. Every one must be rejected,
    and local ranges must be allowed only with `--allow-private`.
  - **Mutation testing** (`npm run mutation`, Stryker): makes small deliberate
    changes to `net-guard.ts` and checks that the tests fail each time.
- **Result:** 24 mutants, 24 killed, mutation score 100% (target was above
  85%).
- **What the score covers:** Only the guard's own logic in `net-guard.ts`. The
  lists of private, loopback, and link-local ranges live in `ipaddr.js` and are
  not mutated. The corpus and property tests are what check that behavior.
- **Why:** The guard is the most important code in the repository, and a
  passing test suite does not show the tests would notice a weakened
  condition. Mutation testing measures that directly.
- **Not covered yet:** DNS rebinding with a resolver that changes its answer
  between lookups, and redirect tricks, need a controlled resolver or server.
  The mutation run is manual and is not part of CI, because it is slow
  compared with the normal checks.
- **Known gap:** The README does not link to the corpus yet, and there is no
  published mutation-score badge.

## Resource limits and politeness (S-03)

- **Decision:** Three flags limit how much a scan can take and how hard it
  hits a target.
  - `--max-duration <seconds>`: a global deadline for the whole scan, 1 to
    3600, default 120. One clock starts when the target is validated. A module
    that runs past it, or that would start after it, stops the scan. The scan
    logs an error and exits with code 3 (scan error).
  - `--timeout <seconds>`: the time limit for each HTTP request, TCP
    connection, and TLS handshake, 1 to 60. Without it, each module keeps its
    own default (10, 3, and 5 seconds).
  - `--concurrency <number>`: how many TCP port checks run at once, 1 to 20.
    Without it, the TCP module keeps its default of 5.
- **Why:** Per-request timeouts alone do not bound a scan. A target that
  answers slowly at every step, or a redirect chain, can add them up with no
  overall limit. The limits also keep a scan from hitting a target harder than
  the owner expects.
- **Strict parsing:** Each flag accepts only whole numbers inside its range.
  Values such as `1.5`, `1e3`, `10s`, a leading space, or an empty string are
  rejected with a usage error before any network activity.
- **Tested against real servers, not mocks:**
  - A real local listener that accepts connections and never answers: with
    `--max-duration 5` the scan stopped after 5.0 seconds with exit code 3.
  - The same listener with `--timeout 2`: the HTTPS request and the TLS
    handshake each stopped at 2000 ms, and the scan finished in 4.5 seconds.
  - A non-routable address that drops packets, with `--timeout 2`: nine port
    checks took 27.7 seconds at `--concurrency 1` and 8.6 seconds at
    `--concurrency 9`.
- **Alternatives considered:** Putting the deadline inside each module.
  Rejected because the CLI owns the order of the steps, so one clock there
  covers every module and any step added later.
- **Known gaps:**
  - The deadline stops the scan between and during steps, but it does not
    cancel a request already in flight. That request ends on its own timeout.
  - `--timeout` does not apply to DNS lookups, and `--concurrency` applies only
    to TCP port checks. The HTTP and TLS modules still run one request at a
    time.
  - There is no pacing between requests and no per-target cooldown. Those
    matter once there is a hosted service (S-03 in the review plan covers the
    future worker).
  - The real-server runs above were manual. No automated test runs the CLI
    against a hanging server yet, and the planned lab does not exist yet.

## Supply-chain checks in CI (S-04, part 2)

- **Decision:** Two automatic checks now guard the repository.
  - **Audit gate:** CI runs `npm audit --omit=dev --audit-level=high` on every
    push and pull request. A high or critical advisory in a dependency that
    ships to users fails the build. Dev-only tools are skipped.
  - **CodeQL:** GitHub's default CodeQL setup scans the code for known
    vulnerability patterns.
- **Why the audit gate skips dev tools:** Advisories in test and lint tools
  never reach users. Failing the build on them would block unrelated work.
  At the time of writing the shipped dependencies have 0 advisories. The
  remaining 12 moderate advisories all come from one `minimatch` issue inside
  ESLint, typescript-eslint, and Stryker, with no safe fix. They are watched
  and left alone, because the only offered fix is an older, breaking version.
- **CodeQL alerts dismissed:** The first scan raised two "Disabling
  certificate validation" alerts, at `rejectUnauthorized: false` in
  `scanner/src/tls/connect.ts` and `scanner/src/tls/legacy-probe.ts`. Both are
  intentional (see "TLS module (Phase 5)" above). Each socket completes the
  handshake, reads the certificate and the trust verdict, and is destroyed. A
  search of the TLS module finds no `write`, `end`, or `pipe` calls on any
  socket. Both alerts were dismissed on GitHub as "Won't fix" with that
  reason written in the comment.
- **Why dismiss and not suppress in code:** The dismissal keeps the reasoning
  visible on GitHub next to the alert. If either call ever starts to send
  data, a new alert is the first thing that should be questioned.
- **Known gaps:** Branch protection, OpenSSF Scorecard, an SBOM on releases,
  and npm provenance for publishing are not set up yet.

## Container hardening (S-02)

- **Decision:** The image already runs as the non-root `node` user. The
  documented way to run it now adds a read-only root filesystem, all Linux
  capabilities dropped, `no-new-privileges`, and a writable `tmpfs` on `/tmp`
  for report files. CI runs the image with those same flags, so a change that
  needs more privileges fails the build.
- **Why:** net-guard is one layer. If it has a bug, or the process is ever
  compromised, the container should still have no extra privileges and no
  place to write except `/tmp`.
- **What was checked:** By hand, on the image built from the Dockerfile, a real
  scan of `example.com` and a real `--json` report write to `/tmp` both worked
  under those flags. The CI step runs `--version` only, so it proves the
  process starts under the restrictions, not that a scan works. It does not
  scan an outside site, so CI does not depend on one being reachable.
- **Egress rules (guidance only):** The scan worker should not be able to
  reach private address ranges or the cloud metadata address
  (`169.254.169.254`) at the network level. On cloud hosts, the metadata
  service should require its token-based version with a hop limit of 1. These
  rules are not enforced by the image and are not tested, because the lab was
  removed. They are written down so a deployment can add them.
- **Alternatives considered:** A `docker-compose.yml` with the settings. Not
  added, because the CI step already proves the flags work and a compose file
  is not on the roadmap.
- **Known gaps:** The egress rules are untested. CI does not run a real scan
  under the flags. A read-only container needs `--tmpfs /tmp` to write a
  report.

## TLS depth: key, signature, validity period and chain (N-01)

- **Decision:** The TLS result now carries the leaf certificate's key type,
  RSA key size and signature algorithm, the application protocol the server
  chose (ALPN), and the list of certificates in the chain. Three rules use the
  leaf data: TLS-008 (RSA key under 2048 bits), TLS-009 (SHA-1 or MD5
  signature) and TLS-010 (HTTP/2 not offered). TLS-011 reports a validity
  period longer than the CA/Browser Forum maximum for the certificate's issue
  date. No rule reads the chain yet.
- **Schema 1.2 and 1.3:** Version 1.2 added `keyType`, `keyBits`,
  `signatureAlgorithm` and `alpnProtocol`. Version 1.3 adds `chain`, one entry
  per certificate with the name, issuer, validity dates, fingerprint, key and
  signature algorithm. The chain holds no raw certificates and no serial
  numbers.
- **Known limit of the version bumps:** The schema version is an exact match,
  so a report saved with `1.0`, `1.1` or `1.2` no longer passes
  `sentinel validate` on a build that writes `1.3`. Accepting several versions
  would be separate work and has not been done.
- **Signature algorithm on older Node:** Node reports `signatureAlgorithm`
  only from v24.9.0. On Node 22 the field was null in CI. Sentinel now reads
  the algorithm identifier from the certificate bytes when Node does not give
  it, and tests that reader against real OpenSSL certificates.
- **Validity period (TLS-011):** The limit depends on the issue date: 200
  days from 2026-03-15, 100 days from 2027-03-15 and 47 days from 2029-03-15.
  Certificates issued earlier are not checked. Self-signed certificates and
  certificates the system trust store did not accept are skipped, because
  private CAs are not bound by this limit. The dates were taken from CA
  vendor pages, not from the Baseline Requirements text. The rule is
  informational.
- **Chain reading:** The chain comes from Node's `getPeerCertificate(true)`,
  following each certificate to its issuer. It stops when a fingerprint
  repeats, and after 10 certificates.
- **Observed on a real scan:** For `example.com` the chain had 4
  certificates, and the last one was issued by a different name than its own
  (a cross-signed root). Sentinel does not know whether the server sent all 4
  or whether Node added the last one from the local trust store. The chain
  should be read as "what Node linked", not as "what the server sent".
- **Alternatives considered:** Storing the raw certificates. Not done, to keep
  the report small and free of bulk data.
- **Known gaps:** The chain is tested only by a real scan of one site, with no
  automated test. TLS-008 to TLS-011 read the leaf only.

## security.txt check and the first body read (N-02)

- **Decision:** Every scan now requests `https://<target>/.well-known/security.txt`
  through the same address checks and redirect handling as the other HTTP
  requests. It is the only request whose body Sentinel reads. All other
  requests still read the headers only.
- **Body limits:** At most 64 KB of the body is read, and the read stops at
  the limit or at the request timeout. The RFC suggests a researcher's parser
  may skip files over 32 KB, so the limit is more generous than that. A body
  that is cut off is reported as `truncated`.
- **What is stored:** The report keeps whether a file was observed, the
  status, the content type, whether a Contact field was present, how many
  Expires fields there were, the first Expires date, whether it had passed,
  and whether the file was signed. The text of the file is never stored,
  because Contact lines can hold a person's email address or phone number.
  This changes the report format, so `schemaVersion` went from `1.3` to `1.4`.
- **What counts as observed:** A 200 response with a `text/plain` content
  type. A web page that answers every path with 200 does not count.
- **Rules:** HTTP-015 (not observed, informational) is not reported when the
  request itself failed, since that is listed under the scan errors instead.
  HTTP-016 (low) covers a missing Contact, a missing Expires, more than one
  Expires, an Expires that is not a date, and an Expires that has passed. The
  RFC says Contact and Expires must be present and Expires must not appear
  more than once. The "has passed" check is done when the scan runs, so the
  rule stays a pure function.
- **Known limit of the version bump:** The schema version is an exact match,
  so a report saved with `1.0` to `1.3` no longer passes `sentinel validate`
  on a build that writes `1.4`. Accepting several versions would be separate
  work and has not been done.
- **Known gaps:** Sentinel does not check the OpenPGP signature, the
  `Canonical` field, or the `Policy` and `Encryption` links, and it does not
  look at the older `/security.txt` location. The HTTPS path was run against
  real sites only for a 404 answer (`example.com`) and a failed connection
  (`scanme.nmap.org`). No live site with a security.txt file was scanned. The
  body reader and the parser are tested with real local servers and the
  examples from the RFC.

## HTTP behavior: Alt-Svc, redirect type and the apex and www pair (N-04)

- **Decision:** Four informational rules were added. HTTP-020 reads the
  `Alt-Svc` header of the final HTTPS response and reports when it does not
  advertise HTTP/3. HTTP-021 reads the existing plain-HTTP check and reports
  when the redirect to HTTPS on the same host uses 302, 303 or 307. HTTP-022
  and HTTP-023 use a new request, described below.
- **The extra request:** For a target that is a registrable domain or its
  `www.` form, Sentinel makes one HTTPS request to the other name, with the
  same address checks and redirect handling as every other request. The
  other name is found with the same public-suffix list the DNS module uses.
  IP addresses, single-label names and other names such as `mail.example.com`
  have no counterpart and cause no request.
- **What is stored:** The report keeps the other name, whether it resolves,
  and its HTTP result, with the same header and cookie redaction as the main
  result. This changes the report format, so `schemaVersion` went from `1.4`
  to `1.5`.
- **Rules:** HTTP-022 is reported when the other name has no address in DNS.
  HTTP-023 is reported when the other name answers with a 2xx status and its
  last URL stays on that name, so it does not redirect to the scanned name. A
  failed request to the other name is listed under the scan errors and
  produces no finding.
- **Fragile point:** A name that does not exist in DNS is reported by core as
  a blocked target with the reason "hostname did not resolve", the same error
  code as a blocked address. Sentinel tells them apart by that reason text. A
  test against the real resolver, using a reserved `.invalid` name, would
  fail if the text changed.
- **Known limit of the version bump:** The schema version is an exact match,
  so a report saved with `1.0` to `1.4` no longer passes `sentinel validate`
  on a build that writes `1.5`. Accepting several versions would be separate
  work and has not been done.
- **Known gaps:** HTTP/3 offered through a DNS HTTPS record is not seen.
  HTTP-021 does not look at caching headers. The apex and www check does not
  read canonical links or say which of the two names should be the main one.
  The rules for HTTP-017 to HTTP-021 have tests on built scan results and a
  real scan of `example.com` only, not tests that run a real server. The
  branches for a blocked address and a timeout on the other name use stand-in
  functions, because the request always uses HTTPS and a local test server
  cannot present a trusted certificate. A real scan of `example.com` showed
  HTTP-023, because its `www` name answers 200 on its own name. HTTP-022 has
  not been seen on a real site.

## MTA-STS and TLS-RPT: DNS records only (N-05, part 1)

- **Decision:** Three rules were added, using DNS only. DNS-012 reports an
  MTA-STS record not observed (informational). DNS-013 reports a TLS-RPT
  record not observed (informational). DNS-014 reports an MTA-STS or TLS-RPT
  record that exists but is malformed (low).
- **Lookups:** Two extra TXT lookups per scan, at `_mta-sts.<name>` and
  `_smtp._tls.<name>`, on the scanned name itself. There is no fallback to a
  parent domain. The final RFC 8460 uses `_smtp._tls`. An older draft used
  `_smtp-tlsrpt`, which Sentinel does not look up.
- **When the rules apply:** Only when the MX lookup answered with at least
  one record that names a mail server. A lookup that failed, for example a
  timeout, is never reported as "not observed". A null MX record (RFC 7505:
  preference 0 and an empty exchange) means the domain accepts no mail, so
  such a name is not judged. This was found by a real scan of `example.com`,
  which publishes a null MX and was first reported by mistake.
- **What counts as malformed:** An MTA-STS record needs `v=STSv1` and an `id`
  of 1 to 32 letters or digits. A TLS-RPT record needs `v=TLSRPTv1` and a
  `rua` with at least one `mailto:` or `https:` address. A name with no
  record at all is reported by DNS-012 or DNS-013, not by DNS-014.
- **What is stored:** The report keeps the raw TXT lookups and the parsed
  records (`mtaStsTxt`, `mtaSts`, `tlsRptTxt`, `tlsRpt`). This changes the
  report format, so `schemaVersion` went from `1.5` to `1.6`.
- **Known limit of the version bump:** The schema version is an exact match,
  so a report saved with `1.0` to `1.5` no longer passes `sentinel validate`
  on a build that writes `1.6`.
- **Known gaps:** The MTA-STS policy file is not fetched, so its mode, its
  `max_age` and its `mx` list are not checked. That is a separate request
  and has not been started. The parsers treat the version tags as
  case-insensitive, and this has not been checked against the RFCs. A `rua`
  address is not checked for accepting reports. The rules for names with a
  real MX record have tests on built scan results only. No scan of an
  allowed target with real MX records has been made. A name with no MX
  (`scanme.nmap.org`) and a name with a null MX (`example.com`) were scanned
  and were not judged, as intended.

## Wildcard DNS probe (N-06)

- **Decision:** One informational rule was added. DNS-015 is reported when a
  random name under the scanned name gets an address in DNS, which means a
  wildcard record appears to answer for names that were never published.
- **The probe:** Two extra lookups per scan, A and AAAA, for
  `sentinel-<12 random hex characters>.<scanned name>`. The name is new on
  every scan. Nothing connects to the answer. IP address targets are not
  judged.
- **Failed lookups:** A timeout or SERVFAIL on the probe is never counted as
  "no wildcard" and is never reported. Only an actual address produces the
  finding. NODATA and NXDOMAIN both mean no wildcard.
- **What is stored:** The report keeps the probe name and both lookup
  results (`wildcard`). This changes the report format, so `schemaVersion`
  went from `1.6` to `1.7`.
- **Known limit of the version bump:** The schema version is an exact match,
  so a report saved with `1.0` to `1.6` no longer passes `sentinel validate`
  on a build that writes `1.7`.
- **Known gaps:** Sentinel cannot tell whether the wildcard is on the scanned
  name or on a parent domain. A resolver that rewrites failed lookups into an
  address can make the probe resolve on a domain with no wildcard. Only A and
  AAAA are probed, so a wildcard for other record types is not seen. The rule
  has tests on built scan results and the probe has tests with a fake
  resolver. A real scan of `example.com` gave NODATA for both lookups and no
  finding. A domain that really has a wildcard has not been scanned.
- **Left out of N-06, to fix after the roadmap:** Dangling CNAME is not
  checked on the scanned name. The CLI calls `resolveTarget` from core first,
  and a name with no address is rejected there as "hostname did not resolve"
  before the DNS module runs, so a dangling CNAME on the scanned name can
  never reach a rule. Changing that touches the SSRF protection in core. The
  apex and www counterpart name could be checked, and that has not been done.
  DNSSEC is not checked. The resolver in `node:dns` on the development
  machine has no DS or DNSKEY lookups and no authenticated-data flag, so it
  needs a DNS client library or hand-written DNS packets, and that choice has
  not been made.

## Certificate Transparency names from crt.sh (N-07)

- **Decision:** One informational rule was added. TLS-012 lists hostnames
  found in public Certificate Transparency logs for the registrable domain of
  the target. It is off by default and runs only with `--ct`. The names also
  appear in the terminal, Markdown and HTML outputs, and in full in the JSON
  report. Sentinel never connects to the names it finds.
- **Why opt-in:** This is the first check that sends data to a third party.
  The registrable domain of the target is sent to crt.sh, and nothing is sent
  to the target or to any name found. IP addresses and names with no
  registrable domain cause no request.
- **The request:** One HTTPS GET to
  `https://crt.sh/?q=%.<domain>&output=json`, through the same request code as
  the other checks, so net-guard checks crt.sh and every redirect hop. The body
  is read up to 8 MB. The timeout is 30 seconds. That value is a guess and has
  not been tuned.
- **What is stored:** The distinct hostnames at or under the domain, sorted,
  at most 1000, wildcards keeping their `*.` prefix. Anything that is not a
  valid hostname is dropped, which removes email addresses and free text that
  crt.sh also returns. The report also keeps the number of distinct
  certificates, counted by issuer and serial number because crt.sh repeats the
  same certificate in several rows, and up to 20 issuers. The certificates
  themselves are not stored. This changes the report format, so
  `schemaVersion` went from `1.7` to `1.8`.
- **Failures:** A timeout, a non-200 status, a cut-off answer or an answer
  that is not a JSON list goes to the scan errors list as module `ct`. It
  never produces a finding.
- **Known limit of the version bump:** The schema version is an exact match,
  so a report saved with `1.0` to `1.7` no longer passes `sentinel validate`
  on a build that writes `1.8`.
- **What was seen on real answers (December 3, 2026):** crt.sh is unreliable.
  A search for `example.com` took 60 seconds and ended in a 502. Searches for
  `nmap.org` gave a 502 after about 29 seconds, a 200 after 18 seconds, and a
  502 in under a second. One scan of `scanme.nmap.org` with `--ct` listed 5
  names from 47 certificates and reported TLS-012. Another scan reported the
  502 under the scan errors and produced no finding. The scanned name
  `scanme.nmap.org` itself was not in the list, because a name appears only
  when a certificate names it. The success path was seen on one real answer
  only. All other tests use hand-written answers in the shape of the real one,
  and no test in CI calls crt.sh.
- **Known gaps, to fix after the roadmap:** The crt.sh JSON output is not a
  documented or stable interface, so it can change without notice. There are
  no retries, and a scan with `--ct` waits the full timeout when crt.sh is
  down. When a request times out, the shared request code tries the next
  address, and the error of the last address, `ENETUNREACH` on a machine with
  no IPv6 route, hides the timeout in the report. A very large domain can give
  an answer above 8 MB, which is reported as an error. Only crt.sh is used, no
  other source of Certificate Transparency data. The JUnit and SARIF outputs
  show only the finding, not the names, and the terminal output lists at most
  50 names. The README does not describe `--ct` yet.

## Baselines: --baseline (N-10, part 1)

- **Decision:** `--baseline <file>` takes a report from an earlier scan,
  written with `--json`, and leaves out of the printed output and the exit
  code every finding that is already in it. A scan whose findings were all
  known exits clean, so a pipeline fails only on new findings. No new file
  format was made, and the report format did not change, so there is no
  schema bump.
- **How a finding is matched:** By rule ID, finding title and, when the
  evidence lists cookies, the sorted cookie names. The title already holds the
  port for TCP-001 and TCP-002. The description and the rest of the evidence
  are left out on purpose, because they hold numbers that change between
  scans, such as the days until a certificate expires.
- **Order of work:** The baseline file is read and checked against the report
  schema before any request is sent. An unreadable file, a file that is not a
  report, or a report with a different schema version stops the scan with the
  usage exit code and a message. A baseline from a different target only
  logs a warning, because comparing two scans of related names can be wanted.
- **What is kept:** `--only` and `--skip` and `--expected-ports` run before
  the baseline. The JSON report written with `--json` still holds every
  finding, known ones included, so it can be used as the next baseline. Only
  the terminal, Markdown, HTML, JUnit and SARIF output and the exit code leave
  out the known findings. The log shows how many were known and how many are
  new.
- **Checks that failed:** A check that did not complete still counts toward
  the exit code as before. The baseline only affects findings.
- **Seen on real scans (December 4, 2026):** A scan of `example.com` was
  saved as a baseline. A second scan against it found 13 known and 0 new, and
  exited 0. A missing baseline file stopped the scan before any request, with
  exit code 2. A scan with port 80 added showed only the new TCP-001 finding.
  The exit codes were read with `sh -c`, because `$status` printed nothing in
  the shell used.
- **Tests:** The key function and the known/new split use built findings. The
  loading of a baseline uses real files in a real temporary directory and real
  reports built from the clean fixture and the real rules.
- **Known gaps, to fix after the roadmap:** Two findings with the same rule
  and title but different evidence count as the same finding. For example,
  when HTTP-018 lists different missing headers, a changed list is still known.
  The schema version is an exact match, so a baseline saved with an older
  schema version stops working after every schema bump and has to be written
  again. The warning for a baseline from a different target has not been seen
  on a real run. A known finding cannot be given a reason or an expiry date.
  That is covered by suppressions, the second part of N-10, described below.
  The README does not describe `--baseline` yet.

## Suppressions: --suppressions (N-10, part 2)

- **Decision:** `--suppressions <file>` reads a JSON file of findings to leave
  out of the printed output and the exit code, each with a reason. The report
  format did not change, so there is no schema bump. The JSON report written
  with `--json` still holds every finding.
- **File format:** `{"suppressions": [{"rule", "reason", "title"?,
"expires"?}]}`. `rule` is a rule ID from the catalog. `reason` is required
  and cannot be blank. `title`, when given, limits the entry to the finding
  with exactly that title, for example one port. `expires` is a date like
  `2027-01-31`.
- **Strict reading:** Unknown keys, unknown rule IDs, a missing reason, a date
  that does not exist and a file over 1 MB or 500 entries are all errors, so a
  typo cannot silently hide a finding. The file is read before any request is
  sent, and a bad file stops the scan with the usage exit code and a message.
- **Expiry:** An entry applies through the whole `expires` day in UTC and
  stops applying from the start of the next day, so the finding shows again.
  The log names each expired entry. It also names each active entry that
  matched no finding in the scan, so old entries do not pile up.
- **Order:** `--only`, `--skip` and `--expected-ports` run first, then
  `--baseline`, then suppressions.
- **Seen on real scans (December 4, 2026):** A scan of `example.com` with a
  file of four entries left out HTTP-001 and the port 443 finding, which was
  matched by its exact title. It showed HTTP-002 again with a warning that its
  entry had expired, and logged the TLS-012 entry as matching nothing. The
  exit code was 1, because other low findings remained. A file with an
  unknown rule ID stopped the scan before any request, with exit code 2.
- **Tests:** Reading a file uses real files in a real temporary directory.
  The matching and expiry tests use built findings and fixed dates, because
  expiry cannot be tested against the real clock without waiting a day. The
  last-day boundary was tested with fixed dates only.
- **Known gaps, to fix after the roadmap:** The reason and the expiry are not
  stored in the report, so a reader of the report cannot tell why a finding
  was left out. A suppression cannot be limited to one target, so one file
  used for several targets hides the rule on all of them. A rule and a title
  must match exactly, so a title that changes wording in a later version stops
  matching, and the log then shows the entry as unused. Using `--baseline` and
  `--suppressions` together has not been run on a real scan. The README does
  not describe `--suppressions` yet.

## Request options: --user-agent and --max-redirects (N-11, part 1)

- **Decision:** `--user-agent <text>` replaces the User-Agent header on the
  requests to the target. `--max-redirects <n>` sets how many redirects each
  of those requests follows, from 1 to 10, with the existing default of 5. The
  report format did not change, so there is no schema bump.
- **Where they apply:** The HTTPS request, the plain HTTP request, the
  security.txt request and the apex and www request, which all pass the same
  options on through the same code. They do not apply to the Certificate
  Transparency request, which keeps Sentinel's own user agent and its own
  redirect limit because it is not a request to the target. They do not apply
  to DNS, TCP or TLS.
- **Checks on the values:** A user agent must be 1 to 200 printable ASCII
  characters, so it cannot carry a line break or another control character
  into a header. Zero is rejected for `--max-redirects`, because the request
  code treats a limit of 0 as an error on the first redirect. That would make
  the plain HTTP check fail on every site that redirects to HTTPS. A bad value
  stops the scan before any request, with the usage exit code.
- **Seen on real runs (December 9, 2026):** A test with a real local HTTP
  server showed the given user agent arriving on every request of a redirect
  chain, and Sentinel's own user agent arriving when none was given. The same
  test showed a chain of three redirects followed with a limit of 3, and a
  limit of 2 stopping with a too-many-redirects error after three requests.
  A scan of `instagram.com`, listed as in scope on Meta's published scope page,
  ran with both flags set. The read of Meta's rules on automated scanning was
  done by the owner of this project. The pages retrieved here did not cover
  those rules, so they are not confirmed here. A value of 0 for
  `--max-redirects` and a user agent with a line break both stopped with exit
  code 2. On the same scan, DNS-012 and DNS-013 were reported on a real name
  that has MX records.
- **Tests:** The value checks call the real functions with real strings. The
  user agent and the redirect limit are tested against a real local server.
  The security.txt and apex and www requests cannot be tested that way,
  because they always use HTTPS and a local server has no trusted
  certificate.
- **Known gaps, to fix after the roadmap:** A custom user agent removes the
  text that tells the owner of a site that Sentinel made the request, so
  nothing in the request says it is a scan unless the user adds that to the
  text. The user agent and the redirect limit are not stored in the report.
  One limit applies to every request, with no separate value per request. The
  header arriving at a real public site was not seen. The README does not
  describe the two flags yet.

## DNS servers: --dns-server (N-11, part 2)

- **Decision:** `--dns-server <list>` sets the DNS servers for the DNS module
  only, the one that reads the A, AAAA, MX, NS, TXT and CAA records, the
  DMARC, MTA-STS and TLS-RPT records and the wildcard probe. The report format
  did not change, so there is no schema bump.
- **What it does not change:** The name lookups that come before the HTTP, TLS
  and TCP requests still go through net-guard and the system resolver, so the
  SSRF protection works as before. This was seen on a real scan: with a server
  that answers nothing, the DNS lookups timed out and every other check still
  ran. The records the DNS module reports can therefore differ from the
  address Sentinel connected to.
- **Checks on the value:** A comma-separated list of at most four IP
  addresses, each with an optional port, in the forms Node accepts. Node's own
  parser decides what is valid. A name such as `dns.google` is rejected, and so
  are empty entries. A bad value stops the scan before any request, with the
  usage exit code. The default resolver settings, 3 seconds and 2 tries, are
  now defined in one place and used with or without this flag.
- **No safety check on the servers:** The servers are not checked against
  net-guard, so a private or loopback address is accepted. The flag is given by
  the person running the scan, and only DNS questions about the target are
  sent to it. The servers are not checked for reachability before the scan.
- **Seen on real scans (December 9, 2026):** A scan of `instagram.com` with
  `1.1.1.1,8.8.8.8` logged the custom servers and reported DNS-012 and
  DNS-013, as with the system servers. A name instead of an address stopped
  with exit code 2. A scan with `192.0.2.1`, a documentation address that
  answers nothing, listed seven DNS lookups as timed out. The other checks
  still ran, and DNS-012 and DNS-013 were not reported, because a timeout is
  never judged.
- **Tests:** The list check and the resolver are tested with real values. A
  real UDP DNS server started by the test, speaking real DNS packets on a real
  socket, answers the questions that `resolveDns` sends, and the test checks
  both what it was asked and what the scan read from its answers. This
  includes the MTA-STS, TLS-RPT and wildcard probe names.
- **Known gaps, to fix after the roadmap:** The failed lookups for MTA-STS,
  TLS-RPT and the wildcard probe are not listed under the scan errors,
  because the error list in `build.ts` covers only seven of the DNS lookups.
  This was seen on the real scan with the silent server, where seven lookups
  were listed and these three were not. The servers used are not stored in the
  report. Only plain DNS over UDP or TCP is used, with no DNS over HTTPS or
  TLS. The README does not describe `--dns-server` yet.

## Config file: --config (N-11, part 3)

- **Decision:** `--config <file>` reads scan options from a JSON file. The
  report format did not change, so there is no schema bump.
- **No automatic search:** The file is read only when it is named with
  `--config`. Sentinel does not look for a config file in the current folder or
  anywhere else, so a file inside a cloned repository can never change a scan
  unless the person running it asks for that file.
- **Keys:** The flag names in camelCase: `ports`, `expectedPorts`, `format`,
  `failOn`, `only`, `skip`, `probeLegacyTls`, `ct`, `baseline`,
  `suppressions`, `userAgent`, `maxRedirects`, `dnsServer`, `maxDuration`,
  `timeout` and `concurrency`. Lists are written as one string, as for the
  flag, switches as true or false and numbers as numbers.
- **`--allow-private` is not allowed in the file.** It switches off the SSRF
  protection, so only the command line can turn it on. A file that contains
  it is rejected, like any unknown key.
- **Strict reading:** Unknown keys, values of the wrong type and a file over 1
  MB stop the scan before any request, with the usage exit code. The values
  that pass are checked afterwards by the same code that checks the flags, so a
  bad value in the file fails the same way a bad flag does.
- **Order of precedence:** A value given on the command line always wins over
  the file. Commander reports where each option value came from, and a config
  value is used unless that source is the command line. The log names the keys
  that the file set.
- **Seen on real scans (December 9, 2026):** A scan of `instagram.com` with a
  file holding five keys applied all five, and printed Markdown. The same scan
  with `--format table` on the command line applied the other four and printed
  the table. An unknown key, `allowPrivate` and a missing file each stopped the
  scan with exit code 2 before any request.
- **Tests:** Loading uses real files in a real temporary directory. The merge
  is tested with a real Commander command parsing real arguments, including
  a flag with two words in its name.
- **Known gaps, to fix after the roadmap:** A path inside the file, for
  `baseline` or `suppressions`, is not read relative to the config file. By the
  code it is used as written, so it depends on the folder Sentinel runs in.
  This was not tested. The target cannot be set in the file. There is no
  environment variable for the file, and no way to list several files. The
  config file is not stored in the report. The keys `maxDuration`, `timeout`,
  `concurrency`, `failOn`, `only` and `skip` have tests on the merge only, not
  a real scan. The README does not describe `--config` yet.
