import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  applySuppressions,
  isExpired,
  loadSuppressions,
  type Suppression,
} from './suppressions.js';

const KNOWN = ['HTTP-001', 'HTTP-002', 'TCP-001'];

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'sentinel-suppressions-'));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function write(content: unknown): Promise<string> {
  const file = path.join(dir, 'suppressions.json');
  await writeFile(file, typeof content === 'string' ? content : JSON.stringify(content));
  return file;
}

describe('loadSuppressions', () => {
  it('reads a valid file from disk', async () => {
    const file = await write({
      suppressions: [
        { rule: 'HTTP-001', reason: 'CSP is set by the CDN' },
        {
          rule: 'TCP-001',
          title: 'TCP port 80 observed open',
          reason: 'redirect only',
          expires: '2027-01-31',
        },
      ],
    });

    const outcome = await loadSuppressions(file, KNOWN);

    expect(outcome.ok).toBe(true);
    expect(outcome.ok && outcome.entries).toHaveLength(2);
    expect(outcome.ok && outcome.entries[1]).toMatchObject({
      rule: 'TCP-001',
      expires: '2027-01-31',
    });
  });

  it('accepts an empty list', async () => {
    expect(await loadSuppressions(await write({ suppressions: [] }), KNOWN)).toEqual({
      ok: true,
      entries: [],
    });
  });

  it('reports a missing file', async () => {
    expect(await loadSuppressions(path.join(dir, 'nope.json'), KNOWN)).toEqual({
      ok: false,
      error: 'file not found',
    });
  });

  it('reports a directory instead of a file', async () => {
    expect(await loadSuppressions(dir, KNOWN)).toEqual({
      ok: false,
      error: 'not a regular file',
    });
  });

  it('reports a file that is not JSON', async () => {
    expect(await loadSuppressions(await write('not json'), KNOWN)).toEqual({
      ok: false,
      error: 'file is not valid JSON',
    });
  });

  it('rejects a file that is not an object with a suppressions list', async () => {
    for (const content of [[], { suppressions: 'x' }, { other: [] }, 'null']) {
      const outcome = await loadSuppressions(await write(content), KNOWN);
      expect(outcome.ok).toBe(false);
      expect(!outcome.ok && outcome.error).toContain('not a valid suppressions file');
    }
  });

  it('rejects an entry with no reason, or a blank one', async () => {
    for (const reason of [undefined, '', '   ']) {
      const outcome = await loadSuppressions(
        await write({ suppressions: [{ rule: 'HTTP-001', reason }] }),
        KNOWN,
      );
      expect(outcome.ok).toBe(false);
      expect(!outcome.ok && outcome.error).toContain('reason');
    }
  });

  it('rejects an unknown rule ID', async () => {
    const outcome = await loadSuppressions(
      await write({ suppressions: [{ rule: 'HTTP-999', reason: 'x' }] }),
      KNOWN,
    );

    expect(outcome).toEqual({ ok: false, error: 'unknown rule(s): HTTP-999' });
  });

  it('rejects a key it does not know, so a typo cannot hide a finding', async () => {
    const outcome = await loadSuppressions(
      await write({ suppressions: [{ rule: 'HTTP-001', reason: 'x', expire: '2027-01-31' }] }),
      KNOWN,
    );

    expect(outcome.ok).toBe(false);
  });

  it('rejects a date that is badly written or does not exist', async () => {
    for (const expires of ['2027-1-31', '31/01/2027', '2027-02-30', '2027-13-01', 'soon']) {
      const outcome = await loadSuppressions(
        await write({ suppressions: [{ rule: 'HTTP-001', reason: 'x', expires }] }),
        KNOWN,
      );
      expect(outcome.ok).toBe(false);
      expect(!outcome.ok && outcome.error).toContain('expires');
    }
  });
});

describe('isExpired', () => {
  const entry = (expires?: string): Suppression => ({
    rule: 'HTTP-001',
    reason: 'x',
    ...(expires === undefined ? {} : { expires }),
  });

  it('never expires without an expires date', () => {
    expect(isExpired(entry(), new Date('2099-01-01T00:00:00Z'))).toBe(false);
  });

  it('still applies during the whole expires day, in UTC', () => {
    expect(isExpired(entry('2026-12-04'), new Date('2026-12-04T00:00:00Z'))).toBe(false);
    expect(isExpired(entry('2026-12-04'), new Date('2026-12-04T23:59:59Z'))).toBe(false);
  });

  it('has expired from the start of the next day', () => {
    expect(isExpired(entry('2026-12-04'), new Date('2026-12-05T00:00:00Z'))).toBe(true);
  });
});

describe('applySuppressions', () => {
  const NOW = new Date('2026-12-04T12:00:00Z');
  const f = (ruleId: string, title: string): { ruleId: string; title: string } => ({
    ruleId,
    title,
  });
  const csp = f('HTTP-001', 'Security header not observed: Content-Security-Policy');
  const hsts = f('HTTP-002', 'Security header not observed: Strict-Transport-Security');
  const port80 = f('TCP-001', 'TCP port 80 observed open');
  const port443 = f('TCP-001', 'TCP port 443 observed open');

  it('leaves out every finding of a suppressed rule', () => {
    const result = applySuppressions(
      [csp, hsts, port80, port443],
      [{ rule: 'TCP-001', reason: 'known' }],
      NOW,
    );

    expect(result.kept).toEqual([csp, hsts]);
    expect(result.suppressed).toBe(2);
  });

  it('with a title, leaves out only the finding with exactly that title', () => {
    const result = applySuppressions(
      [port80, port443],
      [{ rule: 'TCP-001', title: 'TCP port 80 observed open', reason: 'redirect only' }],
      NOW,
    );

    expect(result.kept).toEqual([port443]);
    expect(result.suppressed).toBe(1);
  });

  it('does not match a title that belongs to another rule', () => {
    const result = applySuppressions(
      [csp],
      [{ rule: 'HTTP-002', title: csp.title, reason: 'x' }],
      NOW,
    );

    expect(result.kept).toEqual([csp]);
    expect(result.unused).toHaveLength(1);
  });

  it('shows a finding again once its suppression has expired, and says so', () => {
    const entry = { rule: 'HTTP-001', reason: 'x', expires: '2026-12-03' };

    const result = applySuppressions([csp], [entry], NOW);

    expect(result.kept).toEqual([csp]);
    expect(result.suppressed).toBe(0);
    expect(result.expired).toEqual([entry]);
    expect(result.unused).toEqual([]);
  });

  it('keeps hiding a finding on the last day of its suppression', () => {
    const entry = { rule: 'HTTP-001', reason: 'x', expires: '2026-12-04' };

    const result = applySuppressions([csp], [entry], NOW);

    expect(result.kept).toEqual([]);
    expect(result.expired).toEqual([]);
  });

  it('lists active entries that matched nothing in this scan', () => {
    const matched = { rule: 'HTTP-001', reason: 'x' };
    const unused = { rule: 'HTTP-002', reason: 'x' };

    const result = applySuppressions([csp], [matched, unused], NOW);

    expect(result.unused).toEqual([unused]);
  });

  it('changes nothing when there are no entries', () => {
    expect(applySuppressions([csp, hsts], [], NOW)).toEqual({
      kept: [csp, hsts],
      suppressed: 0,
      applied: [],
      expired: [],
      unused: [],
    });
  });

  it('limits an entry to listed targets', () => {
    const entry = { rule: 'HTTP-001', reason: 'known', targets: ['example.com'] };

    expect(applySuppressions([csp], [entry], NOW, 'EXAMPLE.COM').kept).toEqual([]);
    expect(applySuppressions([csp], [entry], NOW, 'other.example').kept).toEqual([csp]);
  });

  it('counts a finding once when two entries cover it', () => {
    const result = applySuppressions(
      [csp],
      [
        { rule: 'HTTP-001', reason: 'a' },
        { rule: 'HTTP-001', title: csp.title, reason: 'b' },
      ],
      NOW,
    );

    expect(result.suppressed).toBe(1);
    expect(result.unused).toEqual([]);
    expect(result.applied).toEqual([
      { rule: 'HTTP-001', reason: 'a', title: null, expires: null, matchedCount: 1 },
      { rule: 'HTTP-001', reason: 'b', title: csp.title, expires: null, matchedCount: 1 },
    ]);
  });

  it('records reason, title, expiry and match count for applied suppressions', () => {
    const result = applySuppressions(
      [port80, port443],
      [{ rule: 'TCP-001', reason: 'expected web ports', expires: '2026-12-31' }],
      NOW,
    );

    expect(result.applied).toEqual([
      {
        rule: 'TCP-001',
        reason: 'expected web ports',
        title: null,
        expires: '2026-12-31',
        matchedCount: 2,
      },
    ]);
  });
});
