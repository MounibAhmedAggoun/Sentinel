# Portfolio and demo material

## Verified project numbers

Recheck these before publishing:

- 60 rule documentation pages
- 1030 tests passing and 1 skipped (75 test files) in the last repository run recorded here
- 84.49% local line coverage when coverage was last measured
- 5 screen output formats: table, Markdown, HTML, JUnit and SARIF
- No scan results or response samples committed to the repository
- SSRF mutation testing is documented separately and should be cited only from
  the latest successful run

## CV bullets

- Built a TypeScript/Node.js defensive web reconnaissance CLI with DNS, HTTP,
  TCP and TLS modules, 60 documented findings rules and schema-validated JSON reports.
- Hardened outbound scanning with resolve-once/revalidate networking, SSRF
  coverage, Docker hardening, constrained ports and safe report output.
- Established CI/CD for Node 22/24, mutation testing, coverage, schema drift,
  API docs, CLI end-to-end tests, supply-chain audit and GitHub releases.
- Added a composite GitHub Action, multiple report formats and baseline,
  suppression and configuration workflows.

## Demo script

1. Explain that Sentinel observes configuration and does not claim vulnerability.
2. Run on an allowed target:

   ```bash
   npm run build --workspace cli
   node cli/dist/index.js scan example.com --ports 443 --format markdown
   ```

3. Show JSON and schema validation:

   ```bash
   node cli/dist/index.js scan example.com --ports 443 --json /tmp/sentinel.json
   node cli/dist/index.js validate /tmp/sentinel.json
   ```

4. Show a rule page and explain evidence/remediation.
5. Explain the SSRF guard and why private targets require the command-line
   escape hatch.

## Allowed-target notes

- Use `example.com` or `scanme.nmap.org` only within their stated acceptable use.
- Use Instagram only for a minimal Meta bug-bounty-approved demo: one port and no
  `--ct`; re-read current program rules immediately before a demo.
- Never use the lab or --ct in a portfolio demo unless authorization and current
  policy explicitly permit it.
- Write scan output under `/tmp`, not in the repository.

## Talk outline

### Defensive reconnaissance without exploitation

1. Product goal and evidence-first language
2. Architecture: CLI, core, scanner and finding rules
3. SSRF/DNS rebinding controls
4. Report schemas and output safety
5. Real testing and CI
6. Known limits and responsible next features
7. Live allowed-target demo

## Write-up prompts

- "How Sentinel's net-guard prevents DNS rebinding"
- "Why exact report schema versions are a compatibility trade-off"
- "Building a defensive scanner that is useful and not a general-purpose scanner"
- "Teaching CI to catch schema drift and unsafe documentation changes"
