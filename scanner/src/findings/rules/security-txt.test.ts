import { describe, expect, it } from 'vitest';
import { makeScan } from '../fixtures.js';
import { RULE_IDS } from '../ids.js';
import type { ScanResult } from '../types.js';
import { securityTxtRules } from './security-txt.js';

function withSecurityTxt(overrides: Partial<ScanResult['securityTxt']>): ScanResult {
  const base = makeScan();
  return { ...base, securityTxt: { ...base.securityTxt, ...overrides } };
}

const ids = (scan: ScanResult): string[] => securityTxtRules(scan).map((f) => f.ruleId);

describe('securityTxtRules', () => {
  it('produces nothing for a healthy file', () => {
    expect(securityTxtRules(makeScan())).toEqual([]);
  });

  it('notes a missing file as informational', () => {
    const findings = securityTxtRules(
      withSecurityTxt({ observed: false, status: 404, contentType: 'text/html' }),
    );

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_SECURITY_TXT_NOT_OBSERVED]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: { status: 404, contentType: 'text/html' },
    });
    expect(findings[0]?.remediation).not.toBe('');
  });

  it('describes a response with no status without breaking', () => {
    const findings = securityTxtRules(
      withSecurityTxt({ observed: false, status: null, contentType: null }),
    );

    expect(findings[0]?.description).toContain('status none');
  });

  it('does not report anything when the request itself failed', () => {
    const scan = withSecurityTxt({
      observed: false,
      status: null,
      error: { code: 'TIMEOUT', message: 'no response within 10000ms' },
    });

    expect(securityTxtRules(scan)).toEqual([]);
  });

  it('does not also report a problem for a file that was not observed', () => {
    const scan = withSecurityTxt({ observed: false, hasContact: false, expiresCount: 0 });

    expect(ids(scan)).toEqual([RULE_IDS.HTTP_SECURITY_TXT_NOT_OBSERVED]);
  });

  it('reports a file with no Contact field', () => {
    const findings = securityTxtRules(withSecurityTxt({ hasContact: false }));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.HTTP_SECURITY_TXT_PROBLEM]);
    expect(findings[0]).toMatchObject({ severity: 'low', evidence: { hasContact: false } });
    expect(findings[0]?.description).toContain('no Contact field');
  });

  it('reports a file with no Expires field', () => {
    const findings = securityTxtRules(
      withSecurityTxt({ expiresCount: 0, expires: null, expired: false }),
    );

    expect(findings[0]?.ruleId).toBe(RULE_IDS.HTTP_SECURITY_TXT_PROBLEM);
    expect(findings[0]?.description).toContain('no Expires field');
  });

  it('reports more than one Expires field', () => {
    const findings = securityTxtRules(withSecurityTxt({ expiresCount: 2 }));

    expect(findings[0]?.description).toContain('more than one Expires field');
  });

  it('reports an Expires value that is not a date', () => {
    const findings = securityTxtRules(withSecurityTxt({ expiresCount: 1, expires: null }));

    expect(findings[0]?.description).toContain('could not be read as a date');
  });

  it('reports an Expires date that has passed', () => {
    const findings = securityTxtRules(
      withSecurityTxt({ expires: '2020-01-01T00:00:00.000Z', expired: true }),
    );

    expect(findings[0]?.description).toContain('an Expires date that has passed');
    expect(findings[0]?.evidence).toMatchObject({ expired: true });
  });

  it('lists every problem in one finding', () => {
    const findings = securityTxtRules(
      withSecurityTxt({ hasContact: false, expiresCount: 0, expires: null }),
    );

    expect(findings).toHaveLength(1);
    expect(findings[0]?.description).toContain('no Contact field, no Expires field');
  });

  it('never claims a site is vulnerable', () => {
    const findings = [
      ...securityTxtRules(withSecurityTxt({ observed: false })),
      ...securityTxtRules(withSecurityTxt({ hasContact: false })),
    ];

    for (const finding of findings) {
      expect(`${finding.title} ${finding.description}`.toLowerCase()).not.toContain('vulnerable');
    }
  });
});
