import { isIP } from 'node:net';
import type { DnsLookup } from '../../dns/types.js';
import { RULE_IDS } from '../ids.js';
import type { Finding, Rule } from '../types.js';

/**
 * A lookup that failed for a reason other than "no such record" tells us nothing,
 * so rules only conclude "not observed" when the DNS server clearly answered.
 */
function clearlyAbsent<T>(lookup: DnsLookup<T>): boolean {
  if (lookup.ok) return lookup.records.length === 0;
  return lookup.error.code === 'NODATA' || lookup.error.code === 'NXDOMAIN';
}

/** True when the DNS server clearly answered, even if the answer had no matching record. */
function answered<T>(lookup: DnsLookup<T>): boolean {
  return lookup.ok || lookup.error.code === 'NODATA' || lookup.error.code === 'NXDOMAIN';
}

export const dnsRules: Rule = (scan) => {
  const { dns } = scan;

  // SPF, DMARC and CAA are domain records. An IP address has none, so judging
  // one would only produce false "not observed" findings.
  if (isIP(dns.hostname) !== 0) return [];

  const findings: Finding[] = [];

  // SPF lives in the TXT records of the domain itself.
  if (dns.spf === null) {
    if (answered(dns.txt)) {
      findings.push({
        ruleId: RULE_IDS.DNS_SPF_MISSING,
        title: 'SPF record not observed',
        severity: 'low',
        description: `No SPF record was observed in the TXT records for ${dns.hostname}. SPF lists which servers may send email for a domain, and helps receivers spot forged mail. It matters most for domains that send or receive email.`,
        evidence: { hostname: dns.hostname, present: false },
        remediation:
          'If this domain sends email, consider publishing an SPF record. If it never sends email, a record such as "v=spf1 -all" says so.',
      });
    }
  } else if (dns.spf.all === '+all') {
    findings.push({
      ruleId: RULE_IDS.DNS_SPF_PERMISSIVE,
      title: 'SPF record observed that allows any sender',
      severity: 'medium',
      description: `The SPF record for ${dns.hostname} ends in "+all", which permits any server to send email for the domain. That defeats the purpose of SPF.`,
      evidence: { hostname: dns.hostname, raw: dns.spf.raw.slice(0, 200), all: dns.spf.all },
      remediation:
        'Review the SPF record and end it with "-all" or "~all", listing only the servers that should send email.',
    });
  }

  // SPF observed but not enforcing: ends in "?all", or has no "all" and no redirect.
  if (dns.spf !== null) {
    const hasRedirect = /(^|\s)redirect=/i.test(dns.spf.raw);
    const neutral = dns.spf.all === '?all';
    const noVerdict = dns.spf.all === null && !hasRedirect;
    if (neutral || noVerdict) {
      findings.push({
        ruleId: RULE_IDS.DNS_SPF_NO_ENFORCEMENT,
        title: 'SPF record observed without an enforcing policy',
        severity: 'low',
        description: neutral
          ? `The SPF record for ${dns.hostname} ends in "?all", which tells receivers to treat every sender as neutral. Mail from unlisted servers is neither passed nor failed.`
          : `The SPF record for ${dns.hostname} has no "all" mechanism and no redirect, so receivers get no verdict for servers that are not listed.`,
        evidence: {
          hostname: dns.hostname,
          raw: dns.spf.raw.slice(0, 200),
          all: dns.spf.all,
          hasRedirect,
        },
        remediation:
          'Review the SPF record and end it with "-all" or "~all", listing only the servers that should send email.',
      });
    }
  }

  // More than one SPF record is a permanent error under the SPF standard.
  if (dns.txt.ok) {
    const spfRecords = dns.txt.records.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
    if (spfRecords.length > 1) {
      findings.push({
        ruleId: RULE_IDS.DNS_SPF_MULTIPLE_RECORDS,
        title: 'More than one SPF record observed',
        severity: 'low',
        description: `${spfRecords.length} SPF records were observed in the TXT records for ${dns.hostname}. A name may have only one, and receivers may treat several as a permanent error, so SPF checks for this domain may fail.`,
        evidence: {
          hostname: dns.hostname,
          count: spfRecords.length,
          records: spfRecords.map((r) => r.slice(0, 200)),
        },
        remediation:
          'Merge the records into one SPF record, combining their mechanisms, and remove the others.',
      });
    }
  }

  // SPF allows at most 10 mechanisms that need a DNS lookup. Only the record itself
  // is counted here: included records are not followed, so the real total can be higher.
  if (dns.spf !== null) {
    const lookupTerms = dns.spf.raw
      .trim()
      .split(/\s+/)
      .slice(1)
      .filter(
        (term) =>
          /^[+\-~?]?(include|a|mx|ptr|exists)(?=[:/]|$)/i.test(term) || /^redirect=/i.test(term),
      );
    if (lookupTerms.length > 10) {
      findings.push({
        ruleId: RULE_IDS.DNS_SPF_TOO_MANY_LOOKUPS,
        title: 'SPF record observed with more than 10 DNS lookups',
        severity: 'low',
        description: `The SPF record for ${dns.hostname} has ${lookupTerms.length} mechanisms that need a DNS lookup, and the SPF standard allows at most 10. Receivers may treat the record as a permanent error. Included records were not followed, so the real total can be higher.`,
        evidence: {
          hostname: dns.hostname,
          lookupMechanisms: lookupTerms.length,
          limit: 10,
          raw: dns.spf.raw.slice(0, 200),
        },
        remediation:
          'Reduce the number of include, a, mx, ptr, exists and redirect terms, for example by removing unused senders or replacing includes with ip4 or ip6 ranges.',
      });
    }
  }

  // DMARC lives at _dmarc.<hostname>.
  if (dns.dmarc === null) {
    if (answered(dns.dmarcTxt)) {
      findings.push({
        ruleId: RULE_IDS.DNS_DMARC_MISSING,
        title: 'DMARC record not observed',
        severity: 'low',
        description: `No DMARC record was observed at _dmarc.${dns.hostname}, or at the organizational domain's DMARC record. DMARC tells receivers what to do with mail that fails SPF or DKIM checks, and gives the domain owner reports about it.`,
        evidence: { name: `_dmarc.${dns.hostname}`, present: false },
        remediation:
          'Consider publishing a DMARC record, starting with p=none to collect reports before moving to quarantine or reject.',
      });
    }
  } else if (dns.dmarc.policy === 'none') {
    findings.push({
      ruleId: RULE_IDS.DNS_DMARC_MONITORING_ONLY,
      title: 'DMARC record observed with a monitoring-only policy',
      severity: 'informational',
      description: `The DMARC record for ${dns.hostname} uses p=none, which reports failures but does not ask receivers to act on them. This is a common first step.`,
      evidence: { raw: dns.dmarc.raw.slice(0, 200), policy: dns.dmarc.policy },
      remediation: 'Once reports look clean, consider moving to p=quarantine or p=reject.',
    });
  }

  // DMARC tags. Read from the raw record, so the parsed record stays unchanged.
  if (dns.dmarc !== null) {
    const tags = new Map<string, string>();
    for (const part of dns.dmarc.raw.split(';')) {
      const at = part.indexOf('=');
      if (at < 0) continue;
      const key = part.slice(0, at).trim().toLowerCase();
      if (key !== '' && !tags.has(key)) tags.set(key, part.slice(at + 1).trim());
    }

    const rua = tags.get('rua');
    if (rua === undefined || rua === '') {
      findings.push({
        ruleId: RULE_IDS.DNS_DMARC_NO_RUA,
        title: 'DMARC record observed without a reporting address',
        severity: 'informational',
        description: `The DMARC record for ${dns.hostname} has no rua tag, so no address receives aggregate reports about mail that passes or fails the checks. Without reports it is hard to see which mail a stricter policy would affect.`,
        evidence: { raw: dns.dmarc.raw.slice(0, 200), foundAt: dns.dmarcFoundAt },
        remediation:
          'Consider adding a rua tag, such as rua=mailto:dmarc-reports@example.com, to receive aggregate reports.',
      });
    }

    // pct only changes anything for quarantine and reject. p=none is covered by DNS-005.
    const pctText = tags.get('pct');
    const pct = pctText !== undefined && /^\d+$/.test(pctText) ? Number(pctText) : null;
    if (
      pct !== null &&
      pct < 100 &&
      (dns.dmarc.policy === 'quarantine' || dns.dmarc.policy === 'reject')
    ) {
      findings.push({
        ruleId: RULE_IDS.DNS_DMARC_PARTIAL_PCT,
        title: 'DMARC record observed with a partial pct',
        severity: 'low',
        description: `The DMARC record for ${dns.hostname} uses p=${dns.dmarc.policy} with pct=${pct}, so the policy applies to only ${pct}% of the mail that fails the checks. This is a common step while a policy is being rolled out.`,
        evidence: {
          raw: dns.dmarc.raw.slice(0, 200),
          policy: dns.dmarc.policy,
          pct,
          foundAt: dns.dmarcFoundAt,
        },
        remediation: 'Once reports look clean, consider raising pct to 100 or removing the tag.',
      });
    }

    // sp sets the policy for subdomains. It is weaker when it ranks below p.
    const strength: Record<string, number> = { none: 0, quarantine: 1, reject: 2 };
    const subPolicy = tags.get('sp')?.toLowerCase();
    const domainStrength = dns.dmarc.policy !== null ? strength[dns.dmarc.policy] : undefined;
    const subStrength = subPolicy !== undefined ? strength[subPolicy] : undefined;
    if (domainStrength !== undefined && subStrength !== undefined && subStrength < domainStrength) {
      findings.push({
        ruleId: RULE_IDS.DNS_DMARC_WEAK_SUBDOMAIN_POLICY,
        title: 'DMARC record observed with a weaker subdomain policy',
        severity: 'low',
        description: `The DMARC record for ${dns.hostname} sets p=${dns.dmarc.policy} for the domain but sp=${subPolicy} for its subdomains, so mail that claims to come from a subdomain is handled less strictly.`,
        evidence: {
          raw: dns.dmarc.raw.slice(0, 200),
          policy: dns.dmarc.policy,
          subdomainPolicy: subPolicy,
          foundAt: dns.dmarcFoundAt,
        },
        remediation:
          'If subdomains do not need a different policy, consider removing sp or setting it equal to p.',
      });
    }
  }

  if (clearlyAbsent(dns.caa)) {
    findings.push({
      ruleId: RULE_IDS.DNS_CAA_MISSING,
      title: 'CAA record not observed',
      severity: 'informational',
      description: `No CAA record was observed for ${dns.hostname} or any of its parent domains. CAA records restrict which certificate authorities may issue certificates for a domain.`,
      evidence: { hostname: dns.hostname, present: false },
      remediation: 'Consider adding a CAA record naming the certificate authorities you use.',
    });
  }

  // MTA-STS and TLS-RPT only matter for names that receive mail, so they are judged
  // only when the MX lookup clearly answered with at least one record that names a
  // mail server. A record with an empty exchange is a "null MX": the domain says it
  // accepts no mail.
  if (dns.mx.ok && dns.mx.records.some((r) => r.exchange.replace(/\.$/, '') !== '')) {
    const mtaStsName = `_mta-sts.${dns.hostname}`;
    const tlsRptName = `_smtp._tls.${dns.hostname}`;

    if (clearlyAbsent(dns.mtaStsTxt)) {
      findings.push({
        ruleId: RULE_IDS.DNS_MTA_STS_NOT_OBSERVED,
        title: 'MTA-STS record not observed',
        severity: 'informational',
        description: `${dns.hostname} has MX records, but no MTA-STS record was observed at ${mtaStsName}. MTA-STS lets a domain tell sending mail servers to require TLS when they deliver mail to it. It matters only for domains that receive mail.`,
        evidence: { name: mtaStsName, present: false },
        remediation: `If this domain receives mail, consider publishing an MTA-STS TXT record at ${mtaStsName} and serving a policy file at https://mta-sts.${dns.hostname}/.well-known/mta-sts.txt. Starting in testing mode lets you check delivery before enforcing.`,
      });
    }

    if (clearlyAbsent(dns.tlsRptTxt)) {
      findings.push({
        ruleId: RULE_IDS.DNS_TLS_RPT_NOT_OBSERVED,
        title: 'TLS-RPT record not observed',
        severity: 'informational',
        description: `${dns.hostname} has MX records, but no TLS-RPT record was observed at ${tlsRptName}. TLS-RPT asks sending mail servers to report TLS failures when they deliver mail to the domain. It matters only for domains that receive mail.`,
        evidence: { name: tlsRptName, present: false },
        remediation: `If this domain receives mail, consider publishing a TLS-RPT TXT record at ${tlsRptName}, such as "v=TLSRPTv1; rua=mailto:tls-reports@${dns.hostname}".`,
      });
    }

    // A record that exists but cannot be used. A name with no record at all is
    // covered by the two rules above, so it is not reported here.
    const problems: { record: string; name: string; problem: string; raw: string[] }[] = [];

    if (dns.mtaStsTxt.ok && dns.mtaStsTxt.records.length > 0) {
      if (dns.mtaSts === null) {
        problems.push({
          record: 'MTA-STS',
          name: mtaStsName,
          problem: 'no record starting with v=STSv1',
          raw: dns.mtaStsTxt.records.map((r) => r.slice(0, 200)),
        });
      } else if (dns.mtaSts.id === null) {
        problems.push({
          record: 'MTA-STS',
          name: mtaStsName,
          problem: 'no valid id (1 to 32 letters or digits)',
          raw: [dns.mtaSts.raw.slice(0, 200)],
        });
      }
    }

    if (dns.tlsRptTxt.ok && dns.tlsRptTxt.records.length > 0) {
      if (dns.tlsRpt === null) {
        problems.push({
          record: 'TLS-RPT',
          name: tlsRptName,
          problem: 'no record starting with v=TLSRPTv1',
          raw: dns.tlsRptTxt.records.map((r) => r.slice(0, 200)),
        });
      } else if (dns.tlsRpt.rua.length === 0) {
        problems.push({
          record: 'TLS-RPT',
          name: tlsRptName,
          problem: 'no valid rua (a mailto: or https: address)',
          raw: [dns.tlsRpt.raw.slice(0, 200)],
        });
      }
    }

    if (problems.length > 0) {
      findings.push({
        ruleId: RULE_IDS.DNS_MTA_STS_TLS_RPT_MALFORMED,
        title: 'MTA-STS or TLS-RPT record observed but malformed',
        severity: 'low',
        description: `A record was observed for ${problems.map((p) => p.record).join(' and ')} on ${dns.hostname}, but it cannot be used as published: ${problems.map((p) => `${p.record} has ${p.problem}`).join('; ')}. Sending mail servers may ignore it.`,
        evidence: { hostname: dns.hostname, problems },
        remediation:
          'Fix the record so it starts with the version tag (v=STSv1 or v=TLSRPTv1) and carries the required tag: id for MTA-STS, rua for TLS-RPT.',
      });
    }

    const policy = scan.mtaStsPolicy;
    if (dns.mtaSts !== null && policy !== null) {
      if (!policy.observed || policy.error !== null) {
        findings.push({
          ruleId: RULE_IDS.DNS_MTA_STS_POLICY_NOT_OBSERVED,
          title: 'MTA-STS policy file not observed',
          severity: 'informational',
          description: `An MTA-STS TXT record was observed for ${dns.hostname}, but the HTTPS policy file was not served successfully.`,
          evidence: { url: policy.url, status: policy.status, error: policy.error },
          remediation: `Serve a text/plain MTA-STS policy at ${policy.url}.`,
        });
      } else if (
        policy.mode === null ||
        policy.maxAge === null ||
        (policy.mode !== 'none' && policy.mx.length === 0)
      ) {
        findings.push({
          ruleId: RULE_IDS.DNS_MTA_STS_POLICY_MALFORMED,
          title: 'MTA-STS policy file malformed',
          severity: 'low',
          description: `The MTA-STS policy file for ${dns.hostname} was served but required fields or values were missing or invalid.`,
          evidence: { url: policy.url, mode: policy.mode, maxAge: policy.maxAge, mx: policy.mx },
          remediation:
            'Publish a policy with version: STSv1, a valid mode, max_age and mx entries where required.',
        });
      }
    }
  }

  // A random name that nobody published should not resolve. If it gets an address,
  // a wildcard record is answering for it. A failed lookup tells us nothing, so only
  // an actual answer is reported.
  const wildcardAddresses = [
    ...(dns.wildcard.a.ok ? dns.wildcard.a.records : []),
    ...(dns.wildcard.aaaa.ok ? dns.wildcard.aaaa.records : []),
  ];
  if (wildcardAddresses.length > 0) {
    findings.push({
      ruleId: RULE_IDS.DNS_WILDCARD_OBSERVED,
      title: 'Wildcard DNS record observed',
      severity: 'informational',
      description: `A random name under ${dns.hostname} (${dns.wildcard.name}) got an address in DNS, so a wildcard record appears to answer for names that were never published. The wildcard may be on this name or on a parent domain.`,
      evidence: {
        hostname: dns.hostname,
        probe: dns.wildcard.name,
        addresses: wildcardAddresses.slice(0, 10),
      },
      remediation:
        'If the wildcard is not intended, replace it with records for the names that exist. If it is intended, make sure every service that answers on it is meant to be reachable under any name.',
    });
  }

  return findings;
};
