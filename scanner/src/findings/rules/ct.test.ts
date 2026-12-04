import { describe, expect, it } from 'vitest';
import type { CtResult } from '../../ct/types.js';
import { makeScan } from '../fixtures.js';
import { RULE_IDS } from '../ids.js';
import { ctRules } from './ct.js';

function ct(overrides: Partial<CtResult> = {}): CtResult {
  return {
    domain: 'example.com',
    source: 'crt.sh',
    names: ['*.example.com', 'dev.example.com', 'example.com'],
    namesTruncated: false,
    certificates: 2,
    issuers: [{ name: 'C=US, O=Issuer A', certificates: 2 }],
    error: null,
    ...overrides,
  };
}

describe('ctRules', () => {
  it('produces nothing on the clean fixture, where --ct was not used', () => {
    expect(ctRules(makeScan())).toEqual([]);
  });

  it('reports the names found, with counts', () => {
    const findings = ctRules(makeScan({ ct: ct() }));

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: RULE_IDS.TLS_CT_NAMES_OBSERVED,
      title: 'Hostnames observed in public Certificate Transparency logs',
      severity: 'informational',
      evidence: {
        domain: 'example.com',
        source: 'crt.sh',
        names: ['*.example.com', 'dev.example.com', 'example.com'],
        nameCount: 3,
        namesTruncated: false,
        wildcards: 1,
        certificates: 2,
      },
    });
  });

  it('lists at most 20 names in the evidence but counts them all', () => {
    const names = Array.from(
      { length: 30 },
      (_, i) => `h${String(i).padStart(2, '0')}.example.com`,
    );

    const findings = ctRules(makeScan({ ct: ct({ names }) }));

    expect((findings[0]?.evidence.names as string[]).length).toBe(20);
    expect(findings[0]?.evidence.nameCount).toBe(30);
  });

  it('says "or more" when the list was cut', () => {
    const findings = ctRules(makeScan({ ct: ct({ namesTruncated: true }) }));

    expect(findings[0]?.description).toContain('3 or more hostnames');
    expect(findings[0]?.evidence.namesTruncated).toBe(true);
  });

  it('produces nothing when the lookup failed', () => {
    const failed = ct({
      names: [],
      error: { code: 'TIMEOUT', message: 'no response' },
    });

    expect(ctRules(makeScan({ ct: failed }))).toEqual([]);
  });

  it('produces nothing when crt.sh knows no names', () => {
    expect(ctRules(makeScan({ ct: ct({ names: [], certificates: 0, issuers: [] }) }))).toEqual([]);
  });

  it('does not claim a name is vulnerable or reachable', () => {
    const description = ctRules(makeScan({ ct: ct() }))[0]?.description ?? '';

    expect(description.toLowerCase()).not.toContain('vulnerable');
    expect(description).toContain('did not connect');
  });
});
