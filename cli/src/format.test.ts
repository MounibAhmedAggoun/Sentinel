import { describe, expect, it } from 'vitest';
import type { Report } from '@sentinel/scanner';
import { formatTerminal, sanitize } from './format.js';

function report(overrides: Partial<Report> = {}): Report {
  return {
    schemaVersion: '1.2',
    tool: { name: 'sentinel', version: '0.1.0' },
    target: 'example.com',
    startedAt: '2026-10-01T10:00:00.000Z',
    finishedAt: '2026-10-01T10:00:02.000Z',
    durationMs: 2000,
    findings: [],
    errors: [],
    ct: null,
    ...overrides,
  } as Report;
}

const finding = (
  severity: Report['findings'][number]['severity'],
  ruleId: string,
  title: string,
): Report['findings'][number] => ({
  ruleId,
  title,
  severity,
  description: 'd',
  evidence: { a: 1 },
  remediation: 'r',
});

type Ct = NonNullable<Report['ct']>;

const ctResult = (overrides: Partial<Ct> = {}): Ct => ({
  domain: 'example.com',
  source: 'crt.sh',
  names: ['*.example.com', 'dev.example.com', 'example.com'],
  namesTruncated: false,
  certificates: 2,
  issuers: [{ name: 'Issuer A', certificates: 2 }],
  error: null,
  ...overrides,
});

describe('formatTerminal: Certificate Transparency names', () => {
  it('lists the names with counts and the source', () => {
    const text = formatTerminal(report({ ct: ctResult() }));

    expect(text).toContain(
      'Hostnames in public Certificate Transparency logs for example.com (3 names, 2 certificates, source crt.sh):',
    );
    expect(text).toContain('  *.example.com');
    expect(text).toContain('  dev.example.com');
  });

  it('adds a plus to the count when the list was cut', () => {
    const text = formatTerminal(report({ ct: ctResult({ namesTruncated: true }) }));

    expect(text).toContain('(3+ names,');
  });

  it('lists at most 50 names and says how many more there are', () => {
    const names = Array.from(
      { length: 60 },
      (_, i) => `h${String(i).padStart(2, '0')}.example.com`,
    );

    const text = formatTerminal(report({ ct: ctResult({ names }) }));

    expect(text).toContain('  h49.example.com');
    expect(text).not.toContain('h50.example.com');
    expect(text).toContain('... and 10 more (see the JSON report)');
  });

  it('strips control characters from names and the domain', () => {
    const text = formatTerminal(
      report({ ct: ctResult({ domain: 'ex\u001b[31m.com', names: ['a\u001b[31mb.example.com'] }) }),
    );

    expect(text).not.toContain('\u001b');
  });

  it('prints nothing when --ct was not used, failed, or found no names', () => {
    const failed = ctResult({ names: [], error: { code: 'BAD_STATUS', message: 'status 502' } });

    expect(formatTerminal(report({ ct: null }))).not.toContain('Certificate Transparency');
    expect(formatTerminal(report({ ct: failed }))).not.toContain('Certificate Transparency');
    expect(formatTerminal(report({ ct: ctResult({ names: [] }) }))).not.toContain(
      'Certificate Transparency',
    );
  });
});

describe('formatTerminal', () => {
  it('shows the target, timing and a zero count when there are no findings', () => {
    const text = formatTerminal(report());

    expect(text).toContain('Sentinel scan of example.com');
    expect(text).toContain('took 2000 ms');
    expect(text).toContain('Findings: 0 (0 high, 0 medium, 0 low, 0 informational)');
    expect(text).not.toContain('SEVERITY');
  });

  it('lists findings in a table with severity, rule and title', () => {
    const text = formatTerminal(
      report({
        findings: [
          finding('high', 'TLS-001', 'Certificate expiry date has passed'),
          finding('informational', 'TCP-001', 'TCP port 80 observed open'),
        ],
      }),
    );

    expect(text).toContain('Findings: 2 (1 high, 0 medium, 0 low, 1 informational)');
    expect(text).toMatch(/HIGH\s+TLS-001\s+Certificate expiry date has passed/);
    expect(text).toMatch(/INFORMATIONAL\s+TCP-001\s+TCP port 80 observed open/);
  });

  it('truncates very long titles', () => {
    const text = formatTerminal(
      report({ findings: [finding('low', 'HTTP-001', 'x'.repeat(500))] }),
    );

    expect(text).toContain('...');
    expect(text.split('\n').every((line) => line.length < 200)).toBe(true);
  });

  it('lists checks that did not complete', () => {
    const text = formatTerminal(
      report({
        errors: [{ module: 'tls', code: 'TIMEOUT', message: 'no response within 5000ms' }],
      }),
    );

    expect(text).toContain('Checks that did not complete:');
    expect(text).toContain('tls: TIMEOUT (no response within 5000ms)');
  });

  it('omits the errors section when every check worked', () => {
    expect(formatTerminal(report())).not.toContain('did not complete');
  });

  it('strips terminal escape sequences from text a target controls', () => {
    const hostile = 'Server \u001b[31mRED\u001b[0m \u0007bell';
    const text = formatTerminal(report({ findings: [finding('low', 'HTTP-006', hostile)] }));

    expect(text).not.toContain('\u001b');
    expect(text).not.toContain('\u0007');
  });
});

describe('sanitize', () => {
  it('replaces control characters', () => {
    expect(sanitize('a\u001bb\u0000c\u007fd')).toBe('a?b?c?d');
  });

  it('keeps normal text, spaces and unicode', () => {
    expect(sanitize('Hello, wörld 你好')).toBe('Hello, wörld 你好');
  });

  it('replaces newlines so one value cannot fake extra lines', () => {
    expect(sanitize('line one\nline two')).toBe('line one?line two');
  });
});
