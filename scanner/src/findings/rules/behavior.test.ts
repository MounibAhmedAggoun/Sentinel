import { describe, expect, it } from 'vitest';
import { makeScan } from '../fixtures.js';
import { RULE_IDS } from '../ids.js';
import type { ScanResult } from '../types.js';
import { behaviorRules } from './behavior.js';

const ids = (scan: ScanResult): string[] => behaviorRules(scan).map((f) => f.ruleId);

function withAltSvc(value: string | undefined): ScanResult {
  const base = makeScan();
  const hop = base.http.hops[0];
  if (hop === undefined) throw new Error('fixture should have an HTTPS hop');
  const headers = { ...hop.headers };
  delete headers['alt-svc'];
  if (value !== undefined) headers['alt-svc'] = value;
  return { ...base, http: { ...base.http, hops: [{ ...hop, headers }] } };
}

function withPlainRedirect(status: number, location = 'https://example.com/'): ScanResult {
  const base = makeScan();
  const [first, second] = base.httpPlain.hops;
  if (first === undefined || second === undefined) throw new Error('fixture should have two hops');
  return {
    ...base,
    httpPlain: {
      ...base.httpPlain,
      hops: [
        { ...first, status },
        { ...second, url: location },
      ],
    },
  };
}

describe('HTTP/3 advertised (HTTP-020)', () => {
  it('produces nothing when Alt-Svc advertises h3', () => {
    expect(ids(makeScan())).toEqual([]);
  });

  it('notes a response with no Alt-Svc header', () => {
    const findings = behaviorRules(withAltSvc(undefined));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_HTTP3_NOT_ADVERTISED]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: { altSvc: null },
    });
    expect(findings[0]?.remediation).not.toBe('');
  });

  it('notes an Alt-Svc header that does not list h3', () => {
    const findings = behaviorRules(withAltSvc('h2=":443"; ma=3600'));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_HTTP3_NOT_ADVERTISED]);
    expect(findings[0]?.evidence).toMatchObject({ altSvc: 'h2=":443"; ma=3600' });
  });

  it('notes Alt-Svc: clear', () => {
    expect(ids(withAltSvc('clear'))).toEqual([RULE_IDS.HTTP_HTTP3_NOT_ADVERTISED]);
  });

  it('accepts a draft name such as h3-29', () => {
    expect(ids(withAltSvc('h3-29=":443"; ma=3600'))).toEqual([]);
  });

  it('accepts h3 when it is not the first entry', () => {
    expect(ids(withAltSvc('h2=":443", h3=":443"; ma=86400'))).toEqual([]);
  });

  it('does not mistake a longer protocol name for h3', () => {
    expect(ids(withAltSvc('h3x=":443"'))).toEqual([RULE_IDS.HTTP_HTTP3_NOT_ADVERTISED]);
    expect(ids(withAltSvc('h33=":443"'))).toEqual([RULE_IDS.HTTP_HTTP3_NOT_ADVERTISED]);
  });

  it('does not judge a plain-HTTP response, since Alt-Svc is only honored over HTTPS', () => {
    const base = makeScan();
    const first = base.httpPlain.hops[0];
    if (first === undefined) throw new Error('fixture should have a plain hop');
    const scan: ScanResult = {
      ...base,
      http: {
        ...base.http,
        finalUrl: null,
        hops: [],
        error: { code: 'CONNECTION_FAILED' as const, message: 'refused' },
      },
      httpPlain: {
        ...base.httpPlain,
        finalUrl: 'http://example.com/',
        hops: [{ ...first, status: 200, headers: {} }],
      },
    };

    expect(ids(scan)).toEqual([]);
  });

  it('does not judge a scan whose HTTPS request failed for another reason', () => {
    const base = makeScan();
    const scan: ScanResult = {
      ...base,
      http: {
        ...base.http,
        hops: [],
        error: { code: 'TIMEOUT' as const, message: 'slow' },
      },
    };

    expect(ids(scan)).toEqual([]);
  });
});

describe('temporary redirect to HTTPS (HTTP-021)', () => {
  it.each([301, 308])('produces nothing for a permanent %i redirect', (status) => {
    expect(ids(withPlainRedirect(status))).toEqual([]);
  });

  it.each([302, 303, 307])('notes a temporary %i redirect as informational', (status) => {
    const findings = behaviorRules(withPlainRedirect(status));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_TEMPORARY_HTTPS_REDIRECT]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: { startUrl: 'http://example.com/', status },
    });
    expect(findings[0]?.remediation).not.toBe('');
  });

  it('does not report a temporary redirect to a different host name', () => {
    expect(ids(withPlainRedirect(302, 'https://other.example.org/'))).toEqual([]);
  });

  it('does not report a plain-HTTP request that was not redirected', () => {
    const base = makeScan();
    const first = base.httpPlain.hops[0];
    if (first === undefined) throw new Error('fixture should have a plain hop');
    const scan: ScanResult = {
      ...base,
      httpPlain: { ...base.httpPlain, hops: [{ ...first, status: 200 }] },
    };

    expect(ids(scan)).toEqual([]);
  });

  it('does not report when the plain-HTTP request failed', () => {
    const base = makeScan();
    const scan: ScanResult = {
      ...withPlainRedirect(302),
      httpPlain: {
        ...withPlainRedirect(302).httpPlain,
        error: { code: 'TIMEOUT' as const, message: 'slow' },
      },
    };

    expect(ids(scan)).toEqual([]);
    expect(base.httpPlain.error).toBeNull();
  });

  it('never claims a site is vulnerable', () => {
    const findings = [
      ...behaviorRules(withAltSvc(undefined)),
      ...behaviorRules(withPlainRedirect(302)),
    ];

    for (const finding of findings) {
      expect(`${finding.title} ${finding.description}`.toLowerCase()).not.toContain('vulnerab');
    }
  });
});
