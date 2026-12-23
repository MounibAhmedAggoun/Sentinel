#!/usr/bin/env node
import { Command } from 'commander';
import { checkScope, resolveTarget, type ResolveResult, type ScopeRules } from '@sentinel/core';
import {
  buildReport,
  checkTakeover,
  createResolver,
  filterScopedSubdomains,
  RULE_CATALOG,
  DEFAULT_PORTS,
  evaluate,
  fetchHttp,
  fetchCounterpart,
  fetchCt,
  fetchSecurityTxt,
  fetchMtaStsPolicy,
  parseDnsServers,
  parsePorts,
  resolveDns,
  scanPorts,
  scanTls,
  writeReport,
} from '@sentinel/scanner';
import { excludeKnown, loadBaseline } from './baseline.js';
import { applyConfig, loadConfig } from './config.js';
import { parseConcurrency } from './concurrency.js';
import {
  createDeadline,
  DeadlineError,
  DEFAULT_MAX_DURATION_SECONDS,
  parseMaxDuration,
} from './deadline.js';
import { decideExitCode, ExitCode } from './exit-codes.js';
import { DEFAULT_FAIL_ON, hasFindingsAtOrAbove, parseFailOn } from './fail-on.js';
import { formatTerminal, sanitize } from './format.js';
import { formatRuleList } from './format-rules.js';
import { formatHtml } from './format-html.js';
import { formatMarkdown } from './format-markdown.js';
import { formatJunit } from './format-junit.js';
import { formatSarif } from './format-sarif.js';
import { logger } from './logger.js';
import { countFailedModules } from './module-failures.js';
import { parseFormat } from './output-format.js';
import { filterFindings, markExpectedPorts, parseRuleList } from './rule-filter.js';
import { applySuppressions, loadSuppressions, type Suppression } from './suppressions.js';
import { loadScope } from './scope.js';
import { parseMaxRedirects, parseUserAgent } from './request-options.js';
import { parseTimeout } from './timeout.js';
import { targetSchema } from './validate.js';
import { validateReportFile } from './validate-report.js';

import { VERSION } from './version.js';

const program = new Command();

program
  .name('sentinel')
  .description('Web security reconnaissance tool (authorized use only)')
  .version(VERSION);

program
  .command('scan')
  .description('Scan an authorized target')
  .argument('<target>', 'hostname or IP address you are authorized to scan')
  .option('--ports <list>', 'comma-separated ports to check, e.g. 80,443')
  .option(
    '--expected-ports <list>',
    'ports that are meant to be open, e.g. 3306. Sensitive-port findings for them are reported as informational',
  )
  .option('--json <file>', 'also write the full report to this JSON file')
  .option(
    '--config <file>',
    'read options from this JSON file. Flags given on the command line win over the file',
  )
  .option(
    '--format <name>',
    'how to print the result: table, markdown, html, junit, or sarif',
    'table',
  )
  .option(
    '--fail-on <severity>',
    'exit with code 1 when a finding is at or above this severity: informational, low, medium, high',
    DEFAULT_FAIL_ON,
  )
  .option('--only <rules>', 'report only these rules, e.g. HTTP-001,TLS-002')
  .option('--skip <rules>', 'leave these rules out of the report, e.g. DNS-003')
  .option('--allow-private', 'allow private/internal addresses (local testing only)', false)
  .option(
    '--probe-legacy-tls',
    'also probe for outdated TLS versions (a few extra handshakes)',
    false,
  )
  .option(
    '--ct',
    'also list hostnames from public Certificate Transparency logs (sends the domain name to crt.sh)',
    false,
  )
  .option(
    '--baseline <file>',
    'leave out findings that are already in this earlier JSON report, so only new ones are shown and counted',
  )
  .option(
    '--suppressions <file>',
    'JSON file of findings to leave out, each with a reason and an optional expiry date',
  )
  .option(
    '--scope <file>',
    'JSON file listing allowed include/exclude host patterns; out-of-scope targets and redirects are refused',
  )
  .option(
    '--user-agent <text>',
    'send this User-Agent header on requests to the target, instead of the Sentinel default',
  )
  .option(
    '--max-redirects <n>',
    'follow at most this many redirects on each request to the target (1 to 10, default 5)',
  )
  .option(
    '--dns-server <list>',
    'use these DNS servers for the DNS checks, e.g. 1.1.1.1,8.8.8.8 (the other checks still look names up with the system resolver)',
  )
  .option(
    '--max-duration <seconds>',
    'stop the scan if it runs longer than this (1 to 3600)',
    String(DEFAULT_MAX_DURATION_SECONDS),
  )
  .option(
    '--timeout <seconds>',
    'time limit for each HTTP request, TCP connection and TLS handshake (1 to 60)',
  )
  .option('--concurrency <number>', 'how many TCP port checks run at once (1 to 20, default 5)')
  .option('--verbose', 'show additional debug logging for the scan', false)
  .action(
    async (
      rawTarget: string,
      cliOptions: {
        ports?: string;
        expectedPorts?: string;
        json?: string;
        format: string;
        failOn: string;
        only?: string;
        skip?: string;
        allowPrivate: boolean;
        probeLegacyTls: boolean;
        ct: boolean;
        baseline?: string;
        suppressions?: string;
        scope?: string;
        userAgent?: string;
        maxRedirects?: string;
        dnsServer?: string;
        maxDuration: string;
        timeout?: string;
        concurrency?: string;
        config?: string;
        verbose: boolean;
      },
      command: Command,
    ) => {
      let options = cliOptions;
      if (options.verbose) logger.level = 'debug';
      try {
        // A config file applies only when it is named with --config. Flags given on
        // the command line win over it.
        if (cliOptions.config !== undefined) {
          const loaded = await loadConfig(cliOptions.config);
          if (!loaded.ok) {
            logger.error({ reason: loaded.error }, 'invalid config');
            process.exitCode = ExitCode.Usage;
            return;
          }
          const merged = applyConfig(cliOptions, loaded.config, (name) =>
            command.getOptionValueSource(name),
          );
          options = merged.options;
          logger.info({ file: cliOptions.config, applied: merged.applied }, 'config applied');
        }

        const parsed = targetSchema.safeParse(rawTarget);
        if (!parsed.success) {
          logger.error({ reason: parsed.error.issues[0]?.message }, 'invalid target');
          process.exitCode = ExitCode.Usage;
          return;
        }
        const target = parsed.data;

        let ports: number[] = [...DEFAULT_PORTS];
        if (options.ports !== undefined) {
          const parsedPorts = parsePorts(options.ports);
          if (!parsedPorts.ok) {
            logger.error({ reason: parsedPorts.error }, 'invalid ports');
            process.exitCode = ExitCode.Usage;
            return;
          }
          ports = parsedPorts.ports;
        }

        let expectedPorts: number[] = [];
        if (options.expectedPorts !== undefined) {
          const parsedExpected = parsePorts(options.expectedPorts);
          if (!parsedExpected.ok) {
            logger.error({ reason: parsedExpected.error }, 'invalid expected ports');
            process.exitCode = ExitCode.Usage;
            return;
          }
          expectedPorts = parsedExpected.ports;
        }

        const outputFormat = parseFormat(options.format);
        if (!outputFormat.ok) {
          logger.error({ reason: outputFormat.error }, 'invalid format');
          process.exitCode = ExitCode.Usage;
          return;
        }

        const failOn = parseFailOn(options.failOn);
        if (!failOn.ok) {
          logger.error({ reason: failOn.error }, 'invalid fail-on');
          process.exitCode = ExitCode.Usage;
          return;
        }

        if (options.only !== undefined && options.skip !== undefined) {
          logger.error({ reason: 'use either --only or --skip, not both' }, 'invalid rule filter');
          process.exitCode = ExitCode.Usage;
          return;
        }
        const knownRules = RULE_CATALOG.map((entry) => entry.id);
        let ruleFilter: { only?: string[]; skip?: string[] } = {};
        if (options.only !== undefined) {
          const only = parseRuleList(options.only, knownRules);
          if (!only.ok) {
            logger.error({ reason: only.error }, 'invalid --only');
            process.exitCode = ExitCode.Usage;
            return;
          }
          ruleFilter = { only: only.ids };
        }
        if (options.skip !== undefined) {
          const skip = parseRuleList(options.skip, knownRules);
          if (!skip.ok) {
            logger.error({ reason: skip.error }, 'invalid --skip');
            process.exitCode = ExitCode.Usage;
            return;
          }
          ruleFilter = { skip: skip.ids };
        }

        const duration = parseMaxDuration(options.maxDuration);
        if (!duration.ok) {
          logger.error({ reason: duration.error }, 'invalid max duration');
          process.exitCode = ExitCode.Usage;
          return;
        }

        // Without --timeout, each module keeps its own default.
        let timeoutOption: { timeoutMs?: number } = {};
        if (options.timeout !== undefined) {
          const timeout = parseTimeout(options.timeout);
          if (!timeout.ok) {
            logger.error({ reason: timeout.error }, 'invalid timeout');
            process.exitCode = ExitCode.Usage;
            return;
          }
          timeoutOption = { timeoutMs: timeout.ms };
        }

        // Without --concurrency, the TCP module keeps its own default.
        let concurrencyOption: { concurrency?: number } = {};
        if (options.concurrency !== undefined) {
          const concurrency = parseConcurrency(options.concurrency);
          if (!concurrency.ok) {
            logger.error({ reason: concurrency.error }, 'invalid concurrency');
            process.exitCode = ExitCode.Usage;
            return;
          }
          concurrencyOption = { concurrency: concurrency.value };
        }

        // Read the baseline before any request is sent, so a bad file stops the scan early.
        let baselineKeys: Set<string> | null = null;
        if (options.baseline !== undefined) {
          const baseline = await loadBaseline(options.baseline);
          if (!baseline.ok) {
            logger.error({ reason: baseline.error }, 'invalid baseline');
            process.exitCode = ExitCode.Usage;
            return;
          }
          if (baseline.target.toLowerCase() !== target.toLowerCase()) {
            logger.warn(
              { baselineTarget: baseline.target, target },
              'the baseline is from a scan of a different target',
            );
          }
          baselineKeys = baseline.keys;
        }

        // Without these flags, each request keeps its own defaults.
        let requestOptions: { userAgent?: string; maxRedirects?: number } = {};
        if (options.userAgent !== undefined) {
          const userAgent = parseUserAgent(options.userAgent);
          if (!userAgent.ok) {
            logger.error({ reason: userAgent.error }, 'invalid user agent');
            process.exitCode = ExitCode.Usage;
            return;
          }
          requestOptions = { ...requestOptions, userAgent: userAgent.value };
        }
        if (options.maxRedirects !== undefined) {
          const maxRedirects = parseMaxRedirects(options.maxRedirects);
          if (!maxRedirects.ok) {
            logger.error({ reason: maxRedirects.error }, 'invalid max redirects');
            process.exitCode = ExitCode.Usage;
            return;
          }
          requestOptions = { ...requestOptions, maxRedirects: maxRedirects.count };
        }

        // Without --dns-server, the DNS checks use the system's servers.
        let dnsServers: string[] | undefined;
        if (options.dnsServer !== undefined) {
          const servers = parseDnsServers(options.dnsServer);
          if (!servers.ok) {
            logger.error({ reason: servers.error }, 'invalid dns server');
            process.exitCode = ExitCode.Usage;
            return;
          }
          dnsServers = servers.servers;
          logger.info({ dnsServers }, 'using custom DNS servers for the DNS checks');
        }

        // Read the suppressions before any request is sent, so a bad file stops the scan early.
        let suppressionEntries: Suppression[] | null = null;
        if (options.suppressions !== undefined) {
          const loaded = await loadSuppressions(options.suppressions, knownRules);
          if (!loaded.ok) {
            logger.error({ reason: loaded.error }, 'invalid suppressions');
            process.exitCode = ExitCode.Usage;
            return;
          }
          suppressionEntries = loaded.entries;
        }

        // Read and enforce scope before any DNS or network activity.
        let scopeRules: ScopeRules | null = null;
        if (options.scope !== undefined) {
          const loaded = await loadScope(options.scope);
          if (!loaded.ok) {
            logger.error({ reason: loaded.error }, 'invalid scope');
            process.exitCode = ExitCode.Usage;
            return;
          }
          const scopeCheck = checkScope(target, loaded.scope);
          if (!scopeCheck.allowed) {
            logger.error({ target, reason: scopeCheck.reason }, 'target outside scope');
            process.exitCode = ExitCode.Usage;
            return;
          }
          scopeRules = loaded.scope;
          logger.info(
            { file: options.scope, matchedPattern: scopeCheck.matchedPattern },
            'scope enforced',
          );
        }

        logger.info({ target }, 'scan requested');
        logger.debug(
          {
            ports,
            expectedPorts,
            format: outputFormat.format,
            ct: options.ct,
            dnsServers,
          },
          'scan options',
        );

        // One clock for the whole scan. A step that runs past it, or a step that
        // would start after it, stops the scan.
        const withDeadline = createDeadline(duration.ms);

        const result = await withDeadline(() =>
          resolveTarget(target, { allowPrivate: options.allowPrivate }),
        );
        if (!result.allowed) {
          logger.error({ target, reason: result.reason }, 'target rejected');
          process.exitCode = ExitCode.Usage;
          return;
        }
        logger.info({ target, ips: result.ips }, 'target validated');

        const allowPrivate = options.allowPrivate;
        const startedAt = new Date();

        // Resolve once: every module reuses the IPs validated above.
        // Other hosts (e.g. redirect targets and counterpart checks) are checked
        // against the scope file first, then resolved and checked fresh by net-guard.
        const resolveOnce = (
          host: string,
          opts: { allowPrivate: boolean },
        ): Promise<ResolveResult> => {
          if (host.toLowerCase() === target.toLowerCase()) return Promise.resolve(result);
          if (scopeRules !== null) {
            const scopeCheck = checkScope(host, scopeRules);
            if (!scopeCheck.allowed) {
              return Promise.resolve({
                allowed: false,
                reason: `outside scope: ${scopeCheck.reason}`,
              });
            }
          }
          return resolveTarget(host, opts);
        };

        logger.debug({ module: 'dns' }, 'starting scan module');
        const dns = await withDeadline(() => resolveDns(target, createResolver(dnsServers)));
        logger.debug({ module: 'dns' }, 'finished scan module');
        logger.debug({ module: 'http' }, 'starting scan module');
        const http = await withDeadline(() =>
          fetchHttp(`https://${target}/`, {
            allowPrivate,
            resolve: resolveOnce,
            ...timeoutOption,
            ...requestOptions,
          }),
        );
        logger.debug({ module: 'http' }, 'finished scan module');
        logger.debug({ module: 'httpPlain' }, 'starting scan module');
        const httpPlain = await withDeadline(() =>
          fetchHttp(`http://${target}/`, {
            allowPrivate,
            resolve: resolveOnce,
            ...timeoutOption,
            ...requestOptions,
          }),
        );
        logger.debug({ module: 'httpPlain' }, 'finished scan module');
        logger.debug({ module: 'securityTxt' }, 'starting scan module');
        const securityTxt = await withDeadline(() =>
          fetchSecurityTxt(target, {
            allowPrivate,
            resolve: resolveOnce,
            ...timeoutOption,
            ...requestOptions,
          }),
        );
        logger.debug({ module: 'securityTxt' }, 'finished scan module');
        const mtaStsPolicy =
          dns.mtaSts !== null && !target.includes(':')
            ? await withDeadline(() =>
                fetchMtaStsPolicy(target, {
                  allowPrivate,
                  resolve: resolveOnce,
                  ...timeoutOption,
                  ...requestOptions,
                }),
              )
            : null;
        logger.debug({ module: 'counterpart' }, 'starting scan module');
        const counterpart = await withDeadline(() =>
          fetchCounterpart(target, {
            allowPrivate,
            resolve: resolveOnce,
            ...timeoutOption,
            ...requestOptions,
          }),
        );
        logger.debug({ module: 'counterpart' }, 'finished scan module');
        const ct = options.ct
          ? await withDeadline(() => fetchCt(target, { allowPrivate, ...timeoutOption }))
          : null;
        if (options.ct) logger.debug({ module: 'ct' }, 'finished scan module');
        logger.debug({ module: 'tcp' }, 'starting scan module');
        const tcp = await withDeadline(() =>
          scanPorts(target, {
            ports,
            allowPrivate,
            resolve: resolveOnce,
            ...timeoutOption,
            ...concurrencyOption,
          }),
        );
        logger.debug({ module: 'tcp' }, 'finished scan module');
        logger.debug({ module: 'tls' }, 'starting scan module');
        const tls = await withDeadline(() =>
          scanTls(target, {
            allowPrivate,
            probeLegacy: options.probeLegacyTls,
            resolve: resolveOnce,
            ...timeoutOption,
          }),
        );
        logger.debug({ module: 'tls' }, 'finished scan module');

        const scan = {
          target,
          dns,
          http,
          httpPlain,
          securityTxt,
          mtaStsPolicy,
          counterpart,
          ct,
          tcp,
          tls,
        };
        // The scan always runs every check. --only and --skip choose what is reported.
        const allFindings = markExpectedPorts(
          filterFindings(evaluate(scan), ruleFilter),
          expectedPorts,
        );
        // With --baseline, findings that were already in the earlier report are left
        // out of the printed output and the exit code. The JSON report keeps them,
        // so it can be used as the next baseline.
        const known = baselineKeys === null ? null : excludeKnown(allFindings, baselineKeys);
        const afterBaseline = known === null ? allFindings : known.fresh;
        if (known !== null) {
          logger.info({ known: known.known, new: afterBaseline.length }, 'baseline applied');
        }

        // With --suppressions, findings that an active entry covers are left out of the
        // printed output and the exit code. The JSON report still holds them.
        const hidden =
          suppressionEntries === null
            ? null
            : applySuppressions(afterBaseline, suppressionEntries, new Date(), target);
        const findings = hidden === null ? afterBaseline : hidden.kept;
        if (hidden !== null) {
          logger.info({ suppressed: hidden.suppressed }, 'suppressions applied');
          for (const entry of hidden.expired) {
            logger.warn(
              { rule: entry.rule, expires: entry.expires },
              'suppression expired, it no longer hides anything',
            );
          }
          for (const entry of hidden.unused) {
            logger.warn({ rule: entry.rule }, 'suppression matched no finding in this scan');
          }
        }

        const report = buildReport({
          scan,
          findings: allFindings,
          suppressions: hidden?.applied,
          startedAt,
          finishedAt: new Date(),
          toolVersion: VERSION,
          userAgent: requestOptions.userAgent,
          dnsServers,
        });

        if (options.json !== undefined) {
          try {
            await writeReport(report, options.json);
            logger.info({ file: options.json }, 'report written');
          } catch (err) {
            logger.error(
              {
                file: options.json,
                reason: err instanceof Error ? err.message : 'unknown error',
              },
              'could not write report',
            );
            process.exitCode = ExitCode.ScanError;
            return;
          }
        }

        const shown = known === null && hidden === null ? report : { ...report, findings };
        if (outputFormat.format === 'markdown') {
          console.log(formatMarkdown(shown));
        } else if (outputFormat.format === 'html') {
          console.log(formatHtml(shown));
        } else if (outputFormat.format === 'junit') {
          console.log(formatJunit(shown, failOn.severity));
        } else if (outputFormat.format === 'sarif') {
          console.log(formatSarif(shown));
        } else {
          console.log(formatTerminal(shown));
        }

        process.exitCode = decideExitCode({
          modulesRun: 5,
          modulesFailed: countFailedModules(scan),
          hasFindings: hasFindingsAtOrAbove(findings, failOn.severity),
        });
      } catch (err) {
        if (err instanceof DeadlineError) {
          logger.error(
            { maxDurationSeconds: Number(options.maxDuration) },
            'scan stopped: it exceeded the maximum duration',
          );
        } else {
          logger.error(
            { reason: err instanceof Error ? err.message : 'unknown error' },
            'scan failed unexpectedly',
          );
        }
        process.exitCode = ExitCode.ScanError;
      }
    },
  );

program
  .command('validate')
  .description('Check that a file is a valid Sentinel report')
  .argument('<file>', 'path to a JSON report')
  .action(async (file: string) => {
    const outcome = await validateReportFile(file);
    if (!outcome.ok) {
      console.error(`Invalid report: ${sanitize(outcome.error)}`);
      process.exitCode = ExitCode.Usage;
      return;
    }

    const { report } = outcome;
    console.log(
      `Valid Sentinel report (schema ${report.schemaVersion}) for ${sanitize(report.target)}: ` +
        `${report.findings.length} finding(s), ${report.errors.length} check error(s).`,
    );
    process.exitCode = ExitCode.Clean;
  });

program
  .command('rules')
  .description('Show the rules Sentinel checks')
  .command('list')
  .description('List every rule with its ID, severity and finding title')
  .action(() => {
    console.log(formatRuleList(RULE_CATALOG));
  });

program
  .command('recon')
  .description('Check scoped Certificate Transparency hostnames for dangling CNAME records')
  .requiredOption('--scope <file>', 'JSON file listing allowed include/exclude host patterns')
  .requiredOption(
    '--from-report <file>',
    'Sentinel JSON report generated with --ct to supply candidate hostnames',
  )
  .option('--dns-server <list>', 'use these DNS servers for DNS checks, e.g. 1.1.1.1,8.8.8.8')
  .option('--json', 'print the result as JSON instead of plain text', false)
  .action(
    async (options: { scope: string; fromReport: string; dnsServer?: string; json: boolean }) => {
      const loadedScope = await loadScope(options.scope);
      if (!loadedScope.ok) {
        logger.error({ reason: loadedScope.error }, 'invalid scope');
        process.exitCode = ExitCode.Usage;
        return;
      }

      const reportOutcome = await validateReportFile(options.fromReport);
      if (!reportOutcome.ok) {
        logger.error({ reason: reportOutcome.error }, 'invalid report');
        process.exitCode = ExitCode.Usage;
        return;
      }

      let dnsServers: string[] | undefined;
      if (options.dnsServer !== undefined) {
        const servers = parseDnsServers(options.dnsServer);
        if (!servers.ok) {
          logger.error({ reason: servers.error }, 'invalid dns server');
          process.exitCode = ExitCode.Usage;
          return;
        }
        dnsServers = servers.servers;
      }

      const candidateNames = reportOutcome.report.ct?.names ?? [];
      const { inScope, excluded } = filterScopedSubdomains(candidateNames, loadedScope.scope);
      const resolver = createResolver(dnsServers);
      const results = [];
      for (const hostname of inScope) {
        results.push(await checkTakeover(hostname, resolver));
      }

      const dangling = results.filter((entry) => entry.danglingTargets.length > 0);
      const failed = results.filter((entry) => entry.error !== null);

      if (options.json) {
        console.log(
          JSON.stringify(
            {
              sourceReport: options.fromReport,
              checked: inScope.length,
              excluded: excluded.length,
              results,
            },
            null,
            2,
          ),
        );
      } else {
        console.log(
          `Sentinel recon: checked ${inScope.length} in-scope host(s), skipped ${excluded.length} out-of-scope host(s).`,
        );
        for (const entry of dangling) {
          const providers = entry.matchedProviders
            .map((match) => `${sanitize(match.target)} (${sanitize(match.provider)})`)
            .join(', ');
          console.log(
            `  DANGLING  ${sanitize(entry.hostname)} -> ${entry.danglingTargets.map(sanitize).join(', ')}` +
              (providers === '' ? '' : ` [${providers}]`),
          );
        }
        for (const entry of failed) {
          console.log(
            `  ERROR     ${sanitize(entry.hostname)}: ${sanitize(entry.error?.code ?? 'ERROR')} (${sanitize(entry.error?.message ?? '')})`,
          );
        }
        if (dangling.length === 0 && failed.length === 0) {
          console.log('  No dangling CNAME targets observed.');
        }
      }

      process.exitCode = decideExitCode({
        modulesRun: Math.max(1, inScope.length),
        modulesFailed: failed.length,
        hasFindings: dangling.length > 0,
      });
    },
  );

await program.parseAsync();
