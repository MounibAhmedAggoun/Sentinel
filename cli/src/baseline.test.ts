import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { buildReport, evaluate } from '@sentinel/scanner';
import { excludeKnown, findingKey, loadBaseline } from './baseline.js';

// The scanner's test fixtures are not exported, so they are imported by path.
import { makeScan, scanWithHeaders } from '../../scanner/src/findings/fixtures.js';

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'sentinel-baseline-'));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

const finding = (
  ruleId: string,
  title: string,
  evidence: Record<string, unknown> = {},
): { ruleId: string; title: string; evidence: Record<string, unknown> } => ({
  ruleId,
  title,
  evidence,
});

describe('findingKey', () => {
  it('is the same for the same rule and title, whatever else the evidence holds', () => {
    const a = finding('TLS-002', 'Certificate is close to its expiry date', {
      daysUntilExpiry: 20,
    });
    const b = finding('TLS-002', 'Certificate is close to its expiry date', {
      daysUntilExpiry: 19,
    });

    expect(findingKey(a)).toBe(findingKey(b));
  });

  it('differs when the title differs, as it does for a different port', () => {
    const a = finding('TCP-002', 'MySQL port 3306 observed open');
    const b = finding('TCP-002', 'Redis port 6379 observed open');

    expect(findingKey(a)).not.toBe(findingKey(b));
  });

  it('differs when the rule differs', () => {
    expect(findingKey(finding('HTTP-001', 't'))).not.toBe(findingKey(finding('HTTP-002', 't')));
  });

  it('separates findings that name different cookies', () => {
    const a = finding('COOKIE-001', 'Cookie flag not observed: Secure', { cookies: ['sid'] });
    const b = finding('COOKIE-001', 'Cookie flag not observed: Secure', { cookies: ['theme'] });

    expect(findingKey(a)).not.toBe(findingKey(b));
  });

  it('ignores the order of the cookie names', () => {
    const a = finding('COOKIE-002', 't', { cookies: ['a', 'b'] });
    const b = finding('COOKIE-002', 't', { cookies: ['b', 'a'] });

    expect(findingKey(a)).toBe(findingKey(b));
  });

  it('reads cookie names from objects as well as from strings', () => {
    const a = finding('COOKIE-006', 't', { cookies: [{ name: '__Host-sid', secure: false }] });
    const b = finding('COOKIE-006', 't', { cookies: ['__Host-sid'] });

    expect(findingKey(a)).toBe(findingKey(b));
  });
});

describe('excludeKnown', () => {
  it('keeps only the findings that are not in the baseline and counts the rest', () => {
    const known = finding('HTTP-001', 'a');
    const fresh = finding('HTTP-002', 'b');

    const result = excludeKnown([known, fresh], new Set([findingKey(known)]));

    expect(result.fresh).toEqual([fresh]);
    expect(result.known).toBe(1);
  });

  it('keeps everything when the baseline is empty', () => {
    const list = [finding('HTTP-001', 'a'), finding('HTTP-002', 'b')];

    expect(excludeKnown(list, new Set())).toEqual({ fresh: list, known: 0 });
  });

  it('keeps nothing when every finding is already known', () => {
    const list = [finding('HTTP-001', 'a'), finding('HTTP-002', 'b')];

    const result = excludeKnown(list, new Set(list.map(findingKey)));

    expect(result).toEqual({ fresh: [], known: 2 });
  });
});

describe('loadBaseline', () => {
  async function writeReport(name: string, scan = makeScan()): Promise<string> {
    const report = buildReport({
      scan,
      findings: evaluate(scan),
      startedAt: new Date('2026-10-01T10:00:00.000Z'),
      finishedAt: new Date('2026-10-01T10:00:01.000Z'),
      toolVersion: '0.1.0',
    });
    const file = path.join(dir, name);
    await writeFile(file, JSON.stringify(report));
    return file;
  }

  it('reads the findings and the target of a real report file', async () => {
    const scan = scanWithHeaders({ server: 'Apache/2.4.41' });
    const file = await writeReport('before.json', scan);

    const outcome = await loadBaseline(file);

    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(outcome.target).toBe('example.com');
    expect(outcome.keys.size).toBe(evaluate(scan).length);
    expect(outcome.keys.size).toBeGreaterThan(0);
  });

  it('leaves out exactly the findings that a second scan has in common', async () => {
    const before = scanWithHeaders({ server: 'Apache/2.4.41' });
    const baseline = await loadBaseline(await writeReport('before.json', before));
    if (!baseline.ok) throw new Error('baseline did not load');

    // Same site, but now it also sends a version in X-Powered-By.
    const after = scanWithHeaders({ server: 'Apache/2.4.41', 'x-powered-by': 'PHP/8.1.2' });
    const { fresh, known } = excludeKnown(evaluate(after), baseline.keys);

    expect(known).toBe(evaluate(before).length);
    expect(fresh.map((f) => f.ruleId)).toContain('HTTP-007');
    expect(fresh.map((f) => f.ruleId)).not.toContain('HTTP-006');
  });

  it('reports a missing file', async () => {
    const outcome = await loadBaseline(path.join(dir, 'nope.json'));

    expect(outcome).toEqual({ ok: false, error: 'file not found' });
  });

  it('reports a file that is not a Sentinel report', async () => {
    const file = path.join(dir, 'other.json');
    await writeFile(file, JSON.stringify({ hello: 'world' }));

    const outcome = await loadBaseline(file);

    expect(outcome.ok).toBe(false);
    expect(!outcome.ok && outcome.error).toContain('does not match the report schema');
  });
});
