import { describe, expect, it } from 'vitest';
import { CLEAN_HEADERS, makeScan } from '../fixtures.js';
import { RULE_IDS } from '../ids.js';
import type { ScanResult } from '../types.js';
import { behaviorRules } from './behavior.js';

type Counterpart = NonNullable<ScanResult['counterpart']>;

const ids = (scan: ScanResult): string[] => behaviorRules(scan).map((f) => f.ruleId);

function withCounterpart(counterpart: Counterpart | null): ScanResult {
  return { ...makeScan(), counterpart };
}

function answering(status: number, url = 'https://www.example.com/'): Counterpart {
  return {
    hostname: 'www.example.com',
    resolves: true,
    danglingCnameTargets: [],
    http: {
      startUrl: 'https://www.example.com/',
      finalUrl: url,
      hops: [
        {
          url,
          status,
          headers: { ...CLEAN_HEADERS },
          cookies: [],
          remoteIp: '93.184.216.34',
          timingMs: 5,
        },
      ],
      error: null,
    },
  };
}

describe('apex and www counterpart (HTTP-022, HTTP-023)', () => {
  it('produces nothing when the other name redirects to the scanned name', () => {
    expect(ids(makeScan())).toEqual([]);
  });

  it('produces nothing when the target has no counterpart', () => {
    expect(ids(withCounterpart(null))).toEqual([]);
  });

  it('notes a counterpart name that does not exist in DNS', () => {
    const findings = behaviorRules(
      withCounterpart({
        hostname: 'www.example.com',
        resolves: false,
        danglingCnameTargets: [],
        http: null,
      }),
    );

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_COUNTERPART_NOT_RESOLVED]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: { hostname: 'www.example.com' },
    });
    expect(findings[0]?.remediation).not.toBe('');
  });

  it('includes dangling CNAME targets in counterpart evidence', () => {
    const findings = behaviorRules(
      withCounterpart({
        hostname: 'www.example.com',
        resolves: false,
        danglingCnameTargets: ['missing.example.net'],
        http: null,
      }),
    );

    expect(findings[0]?.evidence).toEqual({
      hostname: 'www.example.com',
      danglingCnameTargets: ['missing.example.net'],
    });
  });

  it('notes a counterpart that answers 200 on its own name', () => {
    const findings = behaviorRules(withCounterpart(answering(200)));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_COUNTERPART_NOT_REDIRECTED]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: {
        hostname: 'www.example.com',
        finalUrl: 'https://www.example.com/',
        status: 200,
      },
    });
  });

  it('notes a counterpart that only redirects within its own name', () => {
    const scan = withCounterpart(answering(200, 'https://www.example.com/home'));

    expect(ids(scan)).toEqual([RULE_IDS.HTTP_COUNTERPART_NOT_REDIRECTED]);
  });

  it('does not note a counterpart that answers with an error status', () => {
    expect(ids(withCounterpart(answering(404)))).toEqual([]);
    expect(ids(withCounterpart(answering(503)))).toEqual([]);
  });

  it('does not note a counterpart whose request failed', () => {
    const base = answering(200);
    const failed: Counterpart = {
      ...base,
      http:
        base.http === null ? null : { ...base.http, error: { code: 'TIMEOUT', message: 'slow' } },
    };

    expect(ids(withCounterpart(failed))).toEqual([]);
  });

  it('does not note a name that resolves but has no HTTP result', () => {
    expect(
      ids(
        withCounterpart({
          hostname: 'www.example.com',
          resolves: true,
          danglingCnameTargets: [],
          http: null,
        }),
      ),
    ).toEqual([]);
  });

  it('never claims a site is vulnerable', () => {
    const findings = [
      ...behaviorRules(
        withCounterpart({
          hostname: 'www.example.com',
          resolves: false,
          danglingCnameTargets: [],
          http: null,
        }),
      ),
      ...behaviorRules(withCounterpart(answering(200))),
    ];

    for (const finding of findings) {
      expect(`${finding.title} ${finding.description}`.toLowerCase()).not.toContain('vulnerab');
    }
  });
});
