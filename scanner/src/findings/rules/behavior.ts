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

  return findings;
};
