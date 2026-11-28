import { RULE_IDS } from '../ids.js';
import type { Finding, Rule } from '../types.js';

export const securityTxtRules: Rule = (scan) => {
  const txt = scan.securityTxt;
  // The request did not complete, so nothing can be said about the file.
  if (txt.error !== null) return [];

  const findings: Finding[] = [];

  if (!txt.observed) {
    findings.push({
      ruleId: RULE_IDS.HTTP_SECURITY_TXT_NOT_OBSERVED,
      title: 'security.txt not observed',
      severity: 'informational',
      description: `No security.txt file was served at /.well-known/security.txt on ${scan.target} (status ${txt.status ?? 'none'}, content type ${txt.contentType ?? 'none'}). A security.txt file tells researchers how to report a security problem. Its absence is not a weakness in itself.`,
      evidence: {
        url: txt.url,
        finalUrl: txt.finalUrl,
        status: txt.status,
        contentType: txt.contentType,
      },
      remediation:
        'Consider publishing a security.txt file at /.well-known/security.txt with a Contact and an Expires field (RFC 9116).',
    });
    return findings;
  }

  const problems: string[] = [];
  if (!txt.hasContact) problems.push('no Contact field');
  if (txt.expiresCount > 1) problems.push('more than one Expires field');
  if (txt.expiresCount === 0) problems.push('no Expires field');
  else if (txt.expires === null) problems.push('an Expires value that could not be read as a date');
  else if (txt.expired) problems.push('an Expires date that has passed');

  if (problems.length > 0) {
    findings.push({
      ruleId: RULE_IDS.HTTP_SECURITY_TXT_PROBLEM,
      title: 'security.txt observed with a problem',
      severity: 'low',
      description: `The security.txt file served by ${scan.target} has ${problems.join(', ')}. Researchers may not be able to tell how to report a problem, or may not trust an outdated file.`,
      evidence: {
        url: txt.finalUrl ?? txt.url,
        hasContact: txt.hasContact,
        expiresCount: txt.expiresCount,
        expires: txt.expires,
        expired: txt.expired,
        truncated: txt.truncated,
      },
      remediation:
        'Add a Contact field and an Expires field with a future date, and update the file before it expires (RFC 9116).',
    });
  }

  return findings;
};
