import { describe, expect, it } from 'vitest';
import { evaluate } from '../findings/engine.js';
import { makeScan, scanWithHeaders } from '../findings/fixtures.js';
import { buildReport } from './build.js';
import { reportJsonSchema } from './json-schema.js';
import { reportSchema, SCHEMA_VERSION } from './schema.js';

const STARTED = new Date('2026-10-01T10:00:00.000Z');
const FINISHED = new Date('2026-10-01T10:00:02.500Z');

function build(scan = makeScan()) {
  return buildReport({
    scan,
    findings: evaluate(scan),
    startedAt: STARTED,
    finishedAt: FINISHED,
    toolVersion: '0.1.0',
  });
}

describe('buildReport', () => {
  it('produces a report that passes the schema', () => {
    expect(reportSchema.safeParse(build()).success).toBe(true);
  });

  it('records the schema version, tool, target and timing', () => {
    const report = build();

    expect(report.schemaVersion).toBe(SCHEMA_VERSION);
    expect(report.tool).toEqual({ name: 'sentinel', version: '0.1.0' });
    expect(report.target).toBe('example.com');
    expect(report.startedAt).toBe('2026-10-01T10:00:00.000Z');
    expect(report.durationMs).toBe(2500);
  });

  it('includes findings', () => {
    const scan = scanWithHeaders({});
    const report = build(scan);

    expect(report.findings.length).toBeGreaterThan(0);
    expect(report.findings.every((f) => f.remediation !== '')).toBe(true);
  });

  it('records applied suppressions with reasons and expiry dates', () => {
    const report = buildReport({
      scan: makeScan(),
      findings: [],
      suppressions: [
        {
          rule: 'TCP-001',
          reason: 'approved public port',
          title: 'TCP port 443 observed open',
          expires: '2027-01-31',
          matchedCount: 1,
        },
      ],
      startedAt: STARTED,
      finishedAt: FINISHED,
      toolVersion: '0.1.0',
    });

    expect(report.suppressions).toEqual([
      {
        rule: 'TCP-001',
        reason: 'approved public port',
        title: 'TCP port 443 observed open',
        expires: '2027-01-31',
        matchedCount: 1,
      },
    ]);
  });

  it('has an empty errors list when every check worked', () => {
    expect(build().errors).toEqual([]);
  });

  it('lists failed checks as errors', () => {
    const scan = {
      ...makeScan(),
      tls: { ok: false as const, error: { code: 'TIMEOUT' as const, message: 'slow' } },
      tcp: { ok: false as const, error: { code: 'BLOCKED_TARGET' as const, message: 'blocked' } },
    };

    expect(build(scan).errors).toEqual([
      { module: 'tcp', code: 'BLOCKED_TARGET', message: 'blocked' },
      { module: 'tls', code: 'TIMEOUT', message: 'slow' },
    ]);
  });

  it('treats "no such record" as a normal answer, not an error', () => {
    const base = makeScan();
    const scan = {
      ...base,
      dns: {
        ...base.dns,
        caa: { ok: false as const, error: { code: 'NODATA' as const, message: 'x' } },
      },
    };

    expect(build(scan).errors).toEqual([]);
  });

  it('lists DNS timeouts as errors', () => {
    const base = makeScan();
    const scan = {
      ...base,
      dns: {
        ...base.dns,
        mx: { ok: false as const, error: { code: 'TIMEOUT' as const, message: 'slow' } },
      },
    };

    expect(build(scan).errors).toEqual([{ module: 'dns.mx', code: 'TIMEOUT', message: 'slow' }]);
  });

  it('lists MTA-STS and TLS-RPT lookup failures as errors', () => {
    const base = makeScan();
    const scan = {
      ...base,
      dns: {
        ...base.dns,
        mtaStsTxt: { ok: false as const, error: { code: 'TIMEOUT' as const, message: 'slow' } },
        tlsRptTxt: {
          ok: false as const,
          error: { code: 'SERVFAIL' as const, message: 'dns failed' },
        },
      },
    };

    expect(build(scan).errors).toEqual([
      { module: 'dns.mtaStsTxt', code: 'TIMEOUT', message: 'slow' },
      { module: 'dns.tlsRptTxt', code: 'SERVFAIL', message: 'dns failed' },
    ]);
  });

  it('lists wildcard lookup failures but not NXDOMAIN as errors', () => {
    const base = makeScan();
    const scan = {
      ...base,
      dns: {
        ...base.dns,
        wildcard: {
          ...base.dns.wildcard,
          a: { ok: false as const, error: { code: 'TIMEOUT' as const, message: 'slow' } },
          aaaa: { ok: false as const, error: { code: 'NXDOMAIN' as const, message: 'absent' } },
        },
      },
    };

    expect(build(scan).errors).toEqual([
      { module: 'dns.wildcard.a', code: 'TIMEOUT', message: 'slow' },
    ]);
  });

  it('lists HTTP failures as errors', () => {
    const base = makeScan();
    const scan = {
      ...base,
      httpPlain: { ...base.httpPlain, error: { code: 'TIMEOUT' as const, message: 'slow' } },
    };

    expect(build(scan).errors).toEqual([{ module: 'httpPlain', code: 'TIMEOUT', message: 'slow' }]);
  });

  it('lists a failed security.txt request as an error', () => {
    const base = makeScan();
    const scan = {
      ...base,
      securityTxt: { ...base.securityTxt, error: { code: 'TIMEOUT' as const, message: 'slow' } },
    };

    expect(build(scan).errors).toEqual([
      { module: 'securityTxt', code: 'TIMEOUT', message: 'slow' },
    ]);
  });

  it('never puts cookie values in the report, and drops the raw header entirely', () => {
    const scan = scanWithHeaders({ 'set-cookie': ['sid=SUPERSECRET123; Secure; HttpOnly'] });
    const text = JSON.stringify(build(scan));

    expect(text).not.toContain('SUPERSECRET123');
    expect(text).not.toContain('set-cookie');
  });

  it('redacts every cookie when there are several', () => {
    const scan = scanWithHeaders({ 'set-cookie': ['a=ONE; Secure', 'b=TWO; HttpOnly'] });
    const text = JSON.stringify(build(scan));

    expect(text).not.toContain('ONE');
    expect(text).not.toContain('TWO');
  });

  it('does not change the scan it was given', () => {
    const scan = scanWithHeaders({ 'set-cookie': ['sid=KEEPME; Secure'] });
    build(scan);

    expect(scan.http.hops[0]?.headers['set-cookie']).toEqual(['sid=KEEPME; Secure']);
  });

  it('is deterministic for the same input', () => {
    expect(build()).toEqual(build());
  });

  it('matches a snapshot', () => {
    expect(build(scanWithHeaders({ server: 'Apache/2.4.41' }))).toMatchSnapshot();
  });

  it('drops a header that is not on the allowlist, even if a server echoes a debug token in it', () => {
    const scan = scanWithHeaders({ server: 'nginx', 'x-debug-token': 'abc-secret-123' });
    const text = JSON.stringify(build(scan));

    expect(text).not.toContain('abc-secret-123');
    expect(text).not.toContain('x-debug-token');
    expect(text).toContain('nginx');
  });

  it('strips the query string from a redirect Location header', () => {
    const scan = scanWithHeaders({ location: 'https://example.com/cb?token=abc-secret-123' });
    const text = JSON.stringify(build(scan));

    expect(text).not.toContain('abc-secret-123');
    expect(text).toContain('/cb?[redacted]');
  });

  it('strips the query string from the start and final URLs', () => {
    const base = makeScan();
    const scan = {
      ...base,
      http: {
        ...base.http,
        startUrl: 'https://example.com/?secret=abc123',
        finalUrl: 'https://example.com/landing?token=xyz789',
        hops: [{ ...base.http.hops[0]!, url: 'https://example.com/landing?token=xyz789' }],
      },
    };
    const text = JSON.stringify(build(scan));

    expect(text).not.toContain('abc123');
    expect(text).not.toContain('xyz789');
    expect(text).toContain('?[redacted]');
  });

  it('leaves a URL with no query string unchanged', () => {
    const base = makeScan();
    const text = JSON.stringify(build(base));

    expect(text).toContain('"startUrl":"https://example.com/"');
    expect(text).not.toContain('[redacted]');
  });
});

describe('reportSchema', () => {
  it('rejects a report with the wrong schema version', () => {
    expect(reportSchema.safeParse({ ...build(), schemaVersion: '9.9' }).success).toBe(false);
  });

  it('rejects a report with a missing field', () => {
    const { findings: _removed, ...rest } = build();

    expect(reportSchema.safeParse(rest).success).toBe(false);
  });

  it('rejects an invalid severity', () => {
    const report = build(scanWithHeaders({}));
    const bad = { ...report, findings: [{ ...report.findings[0], severity: 'critical' }] };

    expect(reportSchema.safeParse(bad).success).toBe(false);
  });
});

describe('reportJsonSchema', () => {
  it('exports a JSON Schema document', () => {
    const schema = reportJsonSchema();

    expect(schema['$schema']).toContain('json-schema.org');
    expect(schema['title']).toBe('Sentinel scan report');
    expect(schema['type']).toBe('object');
    expect(Object.keys(schema['properties'] as object)).toContain('findings');
  });
});
