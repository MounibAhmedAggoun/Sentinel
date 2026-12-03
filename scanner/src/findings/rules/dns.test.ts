import { describe, expect, it } from 'vitest';
import type { DnsResult } from '../../dns/types.js';
import { makeScan } from '../fixtures.js';
import { RULE_IDS } from '../ids.js';
import type { ScanResult } from '../types.js';
import { dnsRules } from './dns.js';

function withDns(overrides: Partial<DnsResult>): ScanResult {
  const base = makeScan();
  return { ...base, dns: { ...base.dns, ...overrides } };
}

const NODATA = { ok: false, error: { code: 'NODATA', message: 'no data' } } as const;
const TIMEOUT = { ok: false, error: { code: 'TIMEOUT', message: 'slow' } } as const;
const SERVFAIL = { ok: false, error: { code: 'SERVFAIL', message: 'failed' } } as const;

const ids = (scan: ScanResult): string[] => dnsRules(scan).map((f) => f.ruleId);

describe('dnsRules: clean domain', () => {
  it('produces nothing when SPF, DMARC and CAA are all present', () => {
    expect(dnsRules(makeScan())).toEqual([]);
  });
});

describe('dnsRules: IP address targets', () => {
  const noRecords = { spf: null, dmarc: null, txt: NODATA, dmarcTxt: NODATA, caa: NODATA } as const;

  it('produces nothing for an IPv4 target, even with no SPF, DMARC or CAA records', () => {
    expect(dnsRules(withDns({ hostname: '127.0.0.1', ...noRecords }))).toEqual([]);
  });

  it('produces nothing for an IPv6 target', () => {
    expect(dnsRules(withDns({ hostname: '2606:4700:4700::1111', ...noRecords }))).toEqual([]);
  });

  it('still judges a real domain name with no records', () => {
    expect(ids(withDns({ hostname: 'example.com', ...noRecords }))).toEqual(
      expect.arrayContaining([
        RULE_IDS.DNS_SPF_MISSING,
        RULE_IDS.DNS_DMARC_MISSING,
        RULE_IDS.DNS_CAA_MISSING,
      ]),
    );
  });
});

describe('dnsRules: SPF', () => {
  it('reports a missing SPF record when TXT clearly has none', () => {
    const scan = withDns({ spf: null, txt: { ok: true, records: ['hello'] } });
    const findings = dnsRules(scan);

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_SPF_MISSING]);
    expect(findings[0]).toMatchObject({ severity: 'low', evidence: { present: false } });
    expect(findings[0]?.remediation).not.toBe('');
  });

  it('reports a missing SPF record when TXT lookup returned NODATA', () => {
    expect(ids(withDns({ spf: null, txt: NODATA }))).toEqual([RULE_IDS.DNS_SPF_MISSING]);
  });

  it('stays silent when the TXT lookup timed out', () => {
    expect(ids(withDns({ spf: null, txt: TIMEOUT }))).toEqual([]);
  });

  it('reports "+all" with its own rule ID', () => {
    const findings = dnsRules(withDns({ spf: { raw: 'v=spf1 +all', all: '+all' } }));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_SPF_PERMISSIVE]);
    expect(findings[0]?.severity).toBe('medium');
  });

  it.each(['-all', '~all'] as const)('accepts an SPF record ending in %s', (all) => {
    expect(dnsRules(withDns({ spf: { raw: `v=spf1 ${all}`, all } }))).toEqual([]);
  });

  it('flags an SPF record ending in ?all as not enforcing', () => {
    const findings = dnsRules(withDns({ spf: { raw: 'v=spf1 ?all', all: '?all' } }));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_SPF_NO_ENFORCEMENT]);
    expect(findings[0]?.evidence).toMatchObject({ all: '?all', hasRedirect: false });
  });

  it('flags an SPF record with no all mechanism and no redirect', () => {
    expect(
      dnsRules(withDns({ spf: { raw: 'v=spf1 include:_spf.example.net', all: null } })).map(
        (f) => f.ruleId,
      ),
    ).toEqual([RULE_IDS.DNS_SPF_NO_ENFORCEMENT]);
  });

  it('accepts an SPF record that uses redirect= instead of all', () => {
    expect(
      dnsRules(withDns({ spf: { raw: 'v=spf1 redirect=_spf.example.net', all: null } })),
    ).toEqual([]);
  });
});

describe('dnsRules: DMARC', () => {
  it('reports a missing DMARC record when the lookup clearly found none', () => {
    const scan = withDns({ dmarc: null, dmarcTxt: NODATA });
    const findings = dnsRules(scan);

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_DMARC_MISSING]);
    expect(findings[0]?.evidence).toEqual({ name: '_dmarc.example.com', present: false });
  });

  it('stays silent when the DMARC lookup timed out', () => {
    expect(ids(withDns({ dmarc: null, dmarcTxt: TIMEOUT }))).toEqual([]);
  });

  it('stays silent when the DMARC lookup got SERVFAIL', () => {
    expect(ids(withDns({ dmarc: null, dmarcTxt: SERVFAIL }))).toEqual([]);
  });

  it('reports p=none as informational with its own rule ID', () => {
    const findings = dnsRules(
      withDns({ dmarc: { raw: 'v=DMARC1; p=none; rua=mailto:a@example.com', policy: 'none' } }),
    );

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_DMARC_MONITORING_ONLY]);
    expect(findings[0]?.severity).toBe('informational');
  });

  it.each(['quarantine', 'reject'] as const)('accepts p=%s', (policy) => {
    expect(
      dnsRules(
        withDns({ dmarc: { raw: `v=DMARC1; p=${policy}; rua=mailto:a@example.com`, policy } }),
      ),
    ).toEqual([]);
  });
});

describe('dnsRules: CAA', () => {
  it('reports a missing CAA record as informational', () => {
    const findings = dnsRules(withDns({ caa: NODATA }));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_CAA_MISSING]);
    expect(findings[0]?.severity).toBe('informational');
  });

  it('reports a missing CAA record when the lookup returned an empty list', () => {
    expect(ids(withDns({ caa: { ok: true, records: [] } }))).toEqual([RULE_IDS.DNS_CAA_MISSING]);
  });

  it('stays silent when the CAA lookup timed out', () => {
    expect(ids(withDns({ caa: TIMEOUT }))).toEqual([]);
  });
});

describe('dnsRules: wording', () => {
  it('never claims a vulnerability', () => {
    const scan = withDns({
      spf: null,
      txt: NODATA,
      dmarc: null,
      dmarcTxt: NODATA,
      caa: NODATA,
    });

    for (const finding of dnsRules(scan)) {
      expect(`${finding.title} ${finding.description}`.toLowerCase()).not.toContain('vulnerab');
    }
  });
});

describe('dnsRules: SPF record count and lookup limit', () => {
  const spf = (raw: string): Partial<DnsResult> => ({
    spf: { raw, all: '-all' },
    txt: { ok: true, records: [raw] },
  });
  const includes = (count: number): string =>
    Array.from({ length: count }, (_, i) => `include:s${i}.example.net`).join(' ');

  it('notes more than one SPF record', () => {
    const findings = dnsRules(
      withDns({
        txt: { ok: true, records: ['v=spf1 -all', 'v=spf1 include:_spf.example.net ~all'] },
      }),
    );

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_SPF_MULTIPLE_RECORDS]);
    expect(findings[0]).toMatchObject({ severity: 'low', evidence: { count: 2 } });
  });

  it('does not judge the record count when the TXT lookup failed', () => {
    expect(ids(withDns({ txt: TIMEOUT }))).toEqual([]);
  });

  it('accepts exactly 10 lookup mechanisms', () => {
    expect(ids(withDns(spf(`v=spf1 ${includes(10)} -all`)))).toEqual([]);
  });

  it('notes more than 10 lookup mechanisms', () => {
    const findings = dnsRules(withDns(spf(`v=spf1 ${includes(11)} -all`)));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_SPF_TOO_MANY_LOOKUPS]);
    expect(findings[0]).toMatchObject({
      severity: 'low',
      evidence: { lookupMechanisms: 11, limit: 10 },
    });
  });

  it('counts a, mx, qualified and domain-specific forms', () => {
    const raw =
      'v=spf1 a mx a:mail.example.com mx:mail.example.com ~include:s0.example.net ' +
      `${includes(7).replace('include:s0.example.net ', '')} -all`;

    expect(ids(withDns(spf(raw)))).toEqual([RULE_IDS.DNS_SPF_TOO_MANY_LOOKUPS]);
  });

  it('does not count ip4, ip6 or all as lookups', () => {
    const raw = `v=spf1 ${includes(10)} ip4:192.0.2.0/24 ip6:2001:db8::/32 -all`;

    expect(ids(withDns(spf(raw)))).toEqual([]);
  });
});

describe('dnsRules: DMARC tags', () => {
  const dmarc = (raw: string, policy: 'none' | 'quarantine' | 'reject'): ScanResult =>
    withDns({ dmarc: { raw, policy } });
  const RUA = 'rua=mailto:a@example.com';

  it('notes a DMARC record without rua', () => {
    const findings = dnsRules(dmarc('v=DMARC1; p=reject', 'reject'));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_DMARC_NO_RUA]);
    expect(findings[0]?.severity).toBe('informational');
  });

  it('reads tag names in any letter case', () => {
    expect(ids(dmarc('v=DMARC1; p=reject; RUA=mailto:a@example.com', 'reject'))).toEqual([]);
  });

  it('notes a partial pct with an enforcing policy', () => {
    const findings = dnsRules(dmarc(`v=DMARC1; p=quarantine; pct=50; ${RUA}`, 'quarantine'));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_DMARC_PARTIAL_PCT]);
    expect(findings[0]).toMatchObject({ severity: 'low', evidence: { pct: 50 } });
  });

  it('accepts pct=100', () => {
    expect(ids(dmarc(`v=DMARC1; p=reject; pct=100; ${RUA}`, 'reject'))).toEqual([]);
  });

  it('does not judge pct when the policy is p=none', () => {
    expect(ids(dmarc(`v=DMARC1; p=none; pct=50; ${RUA}`, 'none'))).toEqual([
      RULE_IDS.DNS_DMARC_MONITORING_ONLY,
    ]);
  });

  it('notes a subdomain policy weaker than the domain policy', () => {
    const findings = dnsRules(dmarc(`v=DMARC1; p=reject; sp=none; ${RUA}`, 'reject'));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_DMARC_WEAK_SUBDOMAIN_POLICY]);
    expect(findings[0]).toMatchObject({
      severity: 'low',
      evidence: { policy: 'reject', subdomainPolicy: 'none' },
    });
  });

  it('accepts a subdomain policy that is equal or stronger', () => {
    expect(ids(dmarc(`v=DMARC1; p=reject; sp=reject; ${RUA}`, 'reject'))).toEqual([]);
    expect(ids(dmarc(`v=DMARC1; p=quarantine; sp=reject; ${RUA}`, 'quarantine'))).toEqual([]);
  });
});

describe('dnsRules: MTA-STS and TLS-RPT', () => {
  const MX: DnsResult['mx'] = {
    ok: true,
    records: [{ exchange: 'mail.example.com', priority: 10 }],
  };
  const NONE: DnsResult['mtaStsTxt'] = { ok: true, records: [] };
  const STS = 'v=STSv1; id=20261202000000Z';
  const RPT = 'v=TLSRPTv1; rua=mailto:tls-reports@example.com';

  const healthy: Partial<DnsResult> = {
    mtaStsTxt: { ok: true, records: [STS] },
    mtaSts: { raw: STS, id: '20261202000000Z' },
    tlsRptTxt: { ok: true, records: [RPT] },
    tlsRpt: { raw: RPT, rua: ['mailto:tls-reports@example.com'] },
  };

  const mail = (overrides: Partial<DnsResult>): ScanResult => withDns({ mx: MX, ...overrides });

  it('does not judge a name that has no MX records', () => {
    expect(ids(withDns({ mx: NODATA, mtaStsTxt: NODATA, tlsRptTxt: NODATA }))).toEqual([]);
  });

  it('does not judge when the MX lookup failed', () => {
    expect(ids(withDns({ mx: TIMEOUT, mtaStsTxt: NONE, tlsRptTxt: NONE }))).toEqual([]);
  });

  it('does not judge a name with a null MX record (empty exchange)', () => {
    const nullMx: DnsResult['mx'] = { ok: true, records: [{ exchange: '', priority: 0 }] };

    expect(ids(withDns({ mx: nullMx, mtaStsTxt: NONE, tlsRptTxt: NONE }))).toEqual([]);
  });

  it('judges a name that has a real MX record next to a null one', () => {
    const mixed: DnsResult['mx'] = {
      ok: true,
      records: [
        { exchange: '', priority: 0 },
        { exchange: 'mail.example.com', priority: 10 },
      ],
    };

    expect(ids(withDns({ mx: mixed, mtaStsTxt: NONE, tlsRptTxt: NONE }))).toEqual([
      RULE_IDS.DNS_MTA_STS_NOT_OBSERVED,
      RULE_IDS.DNS_TLS_RPT_NOT_OBSERVED,
    ]);
  });

  it('does not judge an IP address target', () => {
    expect(
      ids(withDns({ hostname: '127.0.0.1', mx: MX, mtaStsTxt: NONE, tlsRptTxt: NONE })),
    ).toEqual([]);
  });

  it('reports both records as not observed when the name has MX records and neither exists', () => {
    const findings = dnsRules(mail({ mtaStsTxt: NONE, tlsRptTxt: NONE }));

    expect(findings.map((f) => f.ruleId)).toEqual([
      RULE_IDS.DNS_MTA_STS_NOT_OBSERVED,
      RULE_IDS.DNS_TLS_RPT_NOT_OBSERVED,
    ]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: { name: '_mta-sts.example.com', present: false },
    });
    expect(findings[1]).toMatchObject({
      severity: 'informational',
      evidence: { name: '_smtp._tls.example.com', present: false },
    });
  });

  it('treats a NODATA or NXDOMAIN answer as not observed', () => {
    expect(ids(mail({ mtaStsTxt: NODATA, tlsRptTxt: NODATA }))).toEqual([
      RULE_IDS.DNS_MTA_STS_NOT_OBSERVED,
      RULE_IDS.DNS_TLS_RPT_NOT_OBSERVED,
    ]);
  });

  it('does not report a record whose lookup failed with a timeout or SERVFAIL', () => {
    expect(ids(mail({ mtaStsTxt: TIMEOUT, tlsRptTxt: SERVFAIL }))).toEqual([]);
  });

  it('produces nothing when both records are valid', () => {
    expect(ids(mail(healthy))).toEqual([]);
  });

  it('reports an MTA-STS record without a valid id', () => {
    const findings = dnsRules(
      mail({
        ...healthy,
        mtaStsTxt: { ok: true, records: ['v=STSv1'] },
        mtaSts: { raw: 'v=STSv1', id: null },
      }),
    );

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_MTA_STS_TLS_RPT_MALFORMED]);
    expect(findings[0]).toMatchObject({
      severity: 'low',
      evidence: { problems: [{ record: 'MTA-STS', name: '_mta-sts.example.com' }] },
    });
  });

  it('reports a TLS-RPT record without a valid rua', () => {
    const findings = dnsRules(
      mail({
        ...healthy,
        tlsRptTxt: { ok: true, records: ['v=TLSRPTv1'] },
        tlsRpt: { raw: 'v=TLSRPTv1', rua: [] },
      }),
    );

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_MTA_STS_TLS_RPT_MALFORMED]);
    expect(findings[0]).toMatchObject({
      severity: 'low',
      evidence: { problems: [{ record: 'TLS-RPT', name: '_smtp._tls.example.com' }] },
    });
  });

  it('lists both problems in one finding', () => {
    const findings = dnsRules(
      mail({
        mtaStsTxt: { ok: true, records: ['v=STSv1'] },
        mtaSts: { raw: 'v=STSv1', id: null },
        tlsRptTxt: { ok: true, records: ['v=TLSRPTv1'] },
        tlsRpt: { raw: 'v=TLSRPTv1', rua: [] },
      }),
    );

    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence.problems).toHaveLength(2);
  });

  it('reports a malformed record, not a missing one, when a TXT record exists without the version tag', () => {
    const findings = dnsRules(
      mail({ ...healthy, mtaStsTxt: { ok: true, records: ['hello'] }, mtaSts: null }),
    );

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_MTA_STS_TLS_RPT_MALFORMED]);
  });
});

describe('dnsRules: wildcard DNS', () => {
  const NAME = 'sentinel-0123456789ab.example.com';
  const NXDOMAIN = { ok: false, error: { code: 'NXDOMAIN', message: 'not found' } } as const;
  const ADDRESS: DnsResult['wildcard']['a'] = { ok: true, records: ['203.0.113.10'] };
  const ADDRESS_V6: DnsResult['wildcard']['aaaa'] = { ok: true, records: ['2001:db8::10'] };

  const probe = (
    a: DnsResult['wildcard']['a'],
    aaaa: DnsResult['wildcard']['aaaa'],
    hostname = 'example.com',
  ): ScanResult => withDns({ hostname, wildcard: { name: NAME, a, aaaa } });

  it('produces nothing when the random name does not resolve', () => {
    expect(ids(probe(NXDOMAIN, NXDOMAIN))).toEqual([]);
    expect(ids(probe(NODATA, NODATA))).toEqual([]);
  });

  it('reports a wildcard when the random name gets an IPv4 address', () => {
    const findings = dnsRules(probe(ADDRESS, NXDOMAIN));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_WILDCARD_OBSERVED]);
    expect(findings[0]).toMatchObject({
      severity: 'informational',
      evidence: { hostname: 'example.com', probe: NAME, addresses: ['203.0.113.10'] },
    });
  });

  it('reports a wildcard when only the IPv6 lookup answers', () => {
    const findings = dnsRules(probe(NXDOMAIN, ADDRESS_V6));

    expect(findings.map((f) => f.ruleId)).toEqual([RULE_IDS.DNS_WILDCARD_OBSERVED]);
    expect(findings[0]).toMatchObject({ evidence: { addresses: ['2001:db8::10'] } });
  });

  it('lists the addresses from both lookups', () => {
    const findings = dnsRules(probe(ADDRESS, ADDRESS_V6));

    expect(findings[0]).toMatchObject({
      evidence: { addresses: ['203.0.113.10', '2001:db8::10'] },
    });
  });

  it('still reports when one lookup answered and the other failed', () => {
    expect(ids(probe(ADDRESS, TIMEOUT))).toEqual([RULE_IDS.DNS_WILDCARD_OBSERVED]);
  });

  it('does not report when the lookups failed with a timeout or SERVFAIL', () => {
    expect(ids(probe(TIMEOUT, SERVFAIL))).toEqual([]);
  });

  it('does not judge an IP address target', () => {
    expect(ids(probe(ADDRESS, ADDRESS_V6, '127.0.0.1'))).toEqual([]);
  });
});
