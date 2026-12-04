import { RULE_IDS } from '../ids.js';
import type { Finding, Rule } from '../types.js';

/** How many names the finding's evidence lists. The report holds the full list. */
const LISTED_NAMES = 20;

/**
 * Reports the hostnames found in public Certificate Transparency logs. It runs
 * only when --ct was used and crt.sh answered. A failed lookup is a scan error,
 * not a finding, and an empty answer says nothing.
 */
export const ctRules: Rule = (scan) => {
  const { ct } = scan;
  if (ct === null || ct.error !== null || ct.names.length === 0) return [];

  const wildcards = ct.names.filter((name) => name.startsWith('*.')).length;
  const finding: Finding = {
    ruleId: RULE_IDS.TLS_CT_NAMES_OBSERVED,
    title: 'Hostnames observed in public Certificate Transparency logs',
    severity: 'informational',
    description: `A crt.sh search found ${ct.names.length}${ct.namesTruncated ? ' or more' : ''} hostnames at or under ${ct.domain} in public certificates, ${wildcards} of them wildcards. Certificate logs are public, so a name listed there can be seen by anyone. A name may no longer exist, and it may not be in the scope of a security program, so check both before testing it. Sentinel did not connect to any of these names.`,
    evidence: {
      domain: ct.domain,
      source: ct.source,
      names: ct.names.slice(0, LISTED_NAMES),
      nameCount: ct.names.length,
      namesTruncated: ct.namesTruncated,
      wildcards,
      certificates: ct.certificates,
    },
    remediation:
      'Check that every listed name is one you expect. A name that should stay private can still appear in certificate logs. Consider a wildcard certificate, or a private certificate authority for internal names, and remove records and certificates for names that are no longer used.',
  };
  return [finding];
};
