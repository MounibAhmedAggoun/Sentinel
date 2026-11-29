import { describe, expect, it } from 'vitest';
import { CLEAN_HEADERS, scanWithHeaders } from '../fixtures.js';
import { RULE_IDS } from '../ids.js';
import { headerRules } from './headers.js';

function ruleIds(headers: Record<string, string | string[]>): string[] {
  return headerRules(scanWithHeaders(headers)).map((f) => f.ruleId);
}

function without(name: string): Record<string, string | string[]> {
  const copy = { ...CLEAN_HEADERS };
  delete copy[name];
  return copy;
}

describe('Permissions-Policy (HTTP-017)', () => {
  it('produces nothing when the header is present', () => {
    expect(ruleIds({ ...CLEAN_HEADERS })).toEqual([]);
  });

  it('notes a missing header as informational', () => {
    const findings = headerRules(scanWithHeaders(without('permissions-policy')));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_PERMISSIONS_POLICY_MISSING]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: { header: 'Permissions-Policy', present: false },
    });
  });
});

describe('cross-origin isolation headers (HTTP-018)', () => {
  it('lists only the headers that are missing', () => {
    const findings = headerRules(scanWithHeaders(without('cross-origin-opener-policy')));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_CROSS_ORIGIN_ISOLATION_MISSING]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: { missing: ['Cross-Origin-Opener-Policy'] },
    });
    expect(findings[0]?.description).toContain('Cross-Origin-Opener-Policy');
    expect(findings[0]?.description).not.toContain('Cross-Origin-Embedder-Policy');
  });

  it('lists all three when none is set, in one finding', () => {
    const headers = without('cross-origin-opener-policy');
    delete headers['cross-origin-embedder-policy'];
    delete headers['cross-origin-resource-policy'];
    const findings = headerRules(scanWithHeaders(headers));

    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toMatchObject({
      missing: [
        'Cross-Origin-Opener-Policy',
        'Cross-Origin-Embedder-Policy',
        'Cross-Origin-Resource-Policy',
      ],
    });
  });
});

describe('CORS allowing the origin "null" (HTTP-019)', () => {
  it('reports Access-Control-Allow-Origin: null as low', () => {
    const findings = headerRules(
      scanWithHeaders({ ...CLEAN_HEADERS, 'access-control-allow-origin': 'null' }),
    );

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_CORS_NULL_ORIGIN]);
    expect(findings[0]).toMatchObject({
      severity: 'low',
      evidence: { allowOrigin: 'null', allowCredentials: false },
    });
    expect(findings[0]?.description).not.toContain('also allows credentials');
  });

  it('says so when credentials are also allowed', () => {
    const findings = headerRules(
      scanWithHeaders({
        ...CLEAN_HEADERS,
        'access-control-allow-origin': 'null',
        'access-control-allow-credentials': 'true',
      }),
    );

    expect(findings[0]?.evidence).toMatchObject({ allowCredentials: true });
    expect(findings[0]?.description).toContain('also allows credentials');
  });

  it('ignores letter case and spaces around the value', () => {
    expect(ruleIds({ ...CLEAN_HEADERS, 'access-control-allow-origin': '  NULL ' })).toEqual([
      RULE_IDS.HTTP_CORS_NULL_ORIGIN,
    ]);
  });

  it('does not report a plain wildcard', () => {
    expect(ruleIds({ ...CLEAN_HEADERS, 'access-control-allow-origin': '*' })).toEqual([]);
  });

  it('does not report a wildcard with credentials, because browsers refuse it', () => {
    expect(
      ruleIds({
        ...CLEAN_HEADERS,
        'access-control-allow-origin': '*',
        'access-control-allow-credentials': 'true',
      }),
    ).toEqual([]);
  });

  it('does not report a specific origin or a missing header', () => {
    expect(
      ruleIds({ ...CLEAN_HEADERS, 'access-control-allow-origin': 'https://app.example.com' }),
    ).toEqual([]);
    expect(ruleIds({ ...CLEAN_HEADERS })).toEqual([]);
  });
});
