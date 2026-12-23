import { RULE_IDS } from '../ids.js';
import { finalHop, headerValue } from '../helpers.js';
import type { Finding, Rule } from '../types.js';

const TEMPORARY_REDIRECTS = new Set([302, 303, 307]);

/** True when an Alt-Svc value lists an HTTP/3 alternative, such as h3=":443" or h3-29=":443". */
function advertisesHttp3(value: string): boolean {
  return /(^|[\s,])h3(-\d+)?\s*=/i.test(value);
}

export const behaviorRules: Rule = (scan) => {
  const findings: Finding[] = [];

  // Alt-Svc is only honored over HTTPS, so a plain-HTTP response is not judged.
  const hop = finalHop(scan);
  if (hop !== null && hop.url.startsWith('https:')) {
    const altSvc = headerValue(hop, 'alt-svc');
    if (altSvc === null || !advertisesHttp3(altSvc)) {
      findings.push({
        ruleId: RULE_IDS.HTTP_HTTP3_NOT_ADVERTISED,
        title: 'HTTP/3 not observed as advertised',
        severity: 'informational',
        description: `The response from ${hop.url} did not include an Alt-Svc header advertising HTTP/3. A server can also offer HTTP/3 through a DNS HTTPS record, which Sentinel does not look at, and HTTP/2 or HTTP/1.1 work well for most sites.`,
        evidence: { altSvc, url: hop.url },
        remediation:
          'Consider enabling HTTP/3 if the web server, proxy or CDN supports it, and advertise it with an Alt-Svc header.',
      });
    }
  }

  // The first redirect of the plain-HTTP check, when it upgrades to HTTPS on the same host.
  const plain = scan.httpPlain;
  const first = plain.hops[0];
  const second = plain.hops[1];
  if (
    plain.error === null &&
    first !== undefined &&
    second !== undefined &&
    first.url.startsWith('http:') &&
    second.url.startsWith('https:') &&
    TEMPORARY_REDIRECTS.has(first.status) &&
    new URL(first.url).hostname === new URL(second.url).hostname
  ) {
    findings.push({
      ruleId: RULE_IDS.HTTP_TEMPORARY_HTTPS_REDIRECT,
      title: 'Temporary redirect from HTTP to HTTPS observed',
      severity: 'informational',
      description: `A request to ${first.url} was redirected to HTTPS with status ${first.status}, which is a temporary redirect. A temporary redirect is not meant to be remembered by browsers, so a visit to the http:// address may start on plain HTTP again. A permanent redirect (301 or 308) can be remembered.`,
      evidence: { startUrl: first.url, status: first.status },
      remediation:
        'Consider using a permanent redirect (301 or 308) from HTTP to HTTPS, together with an HSTS header.',
    });
  }

  // The other name of an apex and www pair, when the target has one.
  const counterpart = scan.counterpart;
  if (counterpart !== null) {
    if (!counterpart.resolves) {
      findings.push({
        ruleId: RULE_IDS.HTTP_COUNTERPART_NOT_RESOLVED,
        title: 'Apex and www counterpart name not observed in DNS',
        severity: 'informational',
        description: `${counterpart.hostname} has no address in DNS, while ${scan.target} was scanned. Visitors who type the other form of the name will not reach the site. Many sites use only one of the two names on purpose.`,
        evidence:
          counterpart.danglingCnameTargets.length > 0
            ? {
                hostname: counterpart.hostname,
                danglingCnameTargets: counterpart.danglingCnameTargets,
              }
            : { hostname: counterpart.hostname },
        remediation: `Consider adding a DNS record for ${counterpart.hostname} that redirects visitors to ${scan.target}, if visitors are likely to use that name.`,
      });
    } else if (counterpart.http !== null && counterpart.http.error === null) {
      const last = counterpart.http.hops.at(-1);
      if (
        last !== undefined &&
        last.status >= 200 &&
        last.status < 300 &&
        new URL(last.url).hostname.toLowerCase() === counterpart.hostname.toLowerCase()
      ) {
        findings.push({
          ruleId: RULE_IDS.HTTP_COUNTERPART_NOT_REDIRECTED,
          title: 'Apex and www names observed answering separately',
          severity: 'informational',
          description: `${counterpart.hostname} answered over HTTPS with status ${last.status} and did not redirect to ${scan.target}. The same content may be served on two names, which can split links, cookies and search results. It can also be two different sites on purpose.`,
          evidence: {
            hostname: counterpart.hostname,
            finalUrl: last.url,
            status: last.status,
          },
          remediation: `Consider redirecting one of the two names to the other with a permanent redirect, so the site has a single address.`,
        });
      }
    }
  }

  return findings;
};
