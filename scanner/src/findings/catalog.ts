import type { Severity } from '@sentinel/core';
import type { RuleId } from './ids.js';

export type RuleArea = 'http' | 'cookie' | 'tls' | 'dns' | 'tcp';

export interface CatalogEntry {
  id: RuleId;
  area: RuleArea;
  /** The finding title. Text in angle brackets changes from finding to finding. */
  title: string;
  /** Every severity this rule can report, lowest first. */
  severities: readonly Severity[];
  /** One sentence on what is observed. */
  summary: string;
}

/** One entry for every rule ID. A test checks that none is missing or repeated. */
export const RULE_CATALOG: readonly CatalogEntry[] = [
  {
    id: 'HTTP-001',
    area: 'http',
    title: 'Security header not observed: Content-Security-Policy',
    severities: ['low'],
    summary: 'No Content-Security-Policy header was seen in the response.',
  },
  {
    id: 'HTTP-002',
    area: 'http',
    title: 'Security header not observed: Strict-Transport-Security',
    severities: ['low'],
    summary: 'No Strict-Transport-Security header was seen in an HTTPS response.',
  },
  {
    id: 'HTTP-003',
    area: 'http',
    title: 'Security header not observed: X-Content-Type-Options',
    severities: ['low'],
    summary: 'The X-Content-Type-Options header was missing or not set to nosniff.',
  },
  {
    id: 'HTTP-004',
    area: 'http',
    title: 'Security header not observed: X-Frame-Options or CSP frame-ancestors',
    severities: ['low'],
    summary: 'Neither an X-Frame-Options header nor a CSP frame-ancestors directive was seen.',
  },
  {
    id: 'HTTP-005',
    area: 'http',
    title: 'Security header not observed: Referrer-Policy',
    severities: ['low'],
    summary: 'No Referrer-Policy header was seen in the response.',
  },
  {
    id: 'HTTP-006',
    area: 'http',
    title: 'Version information observed in Server header',
    severities: ['informational'],
    summary: 'The Server header contains version-like text.',
  },
  {
    id: 'HTTP-007',
    area: 'http',
    title: 'Version information observed in X-Powered-By header',
    severities: ['informational'],
    summary: 'The X-Powered-By header contains version-like text.',
  },
  {
    id: 'HTTP-008',
    area: 'http',
    title: 'Redirect from HTTP to HTTPS not observed',
    severities: ['low'],
    summary: 'A request over plain HTTP was answered without a redirect to HTTPS.',
  },
  {
    id: 'HTTP-009',
    area: 'http',
    title: 'Strict-Transport-Security observed with a short or missing max-age',
    severities: ['low'],
    summary: 'The Strict-Transport-Security header has no max-age value, or one below 180 days.',
  },
  {
    id: 'HTTP-010',
    area: 'http',
    title: 'Content-Security-Policy observed with weak script sources',
    severities: ['low'],
    summary:
      'The script sources in the Content-Security-Policy include unsafe-inline, unsafe-eval or a bare wildcard.',
  },
  {
    id: 'HTTP-011',
    area: 'http',
    title: 'Strict-Transport-Security observed without includeSubDomains',
    severities: ['informational'],
    summary: 'The Strict-Transport-Security header has no includeSubDomains directive.',
  },
  {
    id: 'HTTP-012',
    area: 'http',
    title: 'Strict-Transport-Security observed without preload',
    severities: ['informational'],
    summary: 'The Strict-Transport-Security header has no preload directive.',
  },
  {
    id: 'HTTP-013',
    area: 'http',
    title: 'Content-Security-Policy observed without an object-src restriction',
    severities: ['informational'],
    summary:
      'The Content-Security-Policy has no object-src directive and no default-src to fall back on.',
  },
  {
    id: 'HTTP-014',
    area: 'http',
    title: 'Content-Security-Policy observed without a base-uri directive',
    severities: ['informational'],
    summary: 'The Content-Security-Policy has no base-uri directive.',
  },
  {
    id: 'HTTP-015',
    area: 'http',
    title: 'security.txt not observed',
    severities: ['informational'],
    summary: 'No security.txt file was served at /.well-known/security.txt.',
  },
  {
    id: 'HTTP-016',
    area: 'http',
    title: 'security.txt observed with a problem',
    severities: ['low'],
    summary: 'The security.txt file has no Contact field, no usable Expires field, or has expired.',
  },
  {
    id: 'HTTP-017',
    area: 'http',
    title: 'Security header not observed: Permissions-Policy',
    severities: ['informational'],
    summary: 'The response has no Permissions-Policy header.',
  },
  {
    id: 'HTTP-018',
    area: 'http',
    title: 'Cross-origin isolation headers not observed',
    severities: ['informational'],
    summary:
      'The response is missing one or more of Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy and Cross-Origin-Resource-Policy.',
  },
  {
    id: 'HTTP-019',
    area: 'http',
    title: 'CORS observed allowing the origin "null"',
    severities: ['low'],
    summary: 'The response has Access-Control-Allow-Origin set to null.',
  },
  {
    id: 'HTTP-020',
    area: 'http',
    title: 'HTTP/3 not observed as advertised',
    severities: ['informational'],
    summary: 'The response has no Alt-Svc header that advertises HTTP/3.',
  },
  {
    id: 'HTTP-021',
    area: 'http',
    title: 'Temporary redirect from HTTP to HTTPS observed',
    severities: ['informational'],
    summary: 'The redirect from HTTP to HTTPS uses a temporary status code.',
  },
  {
    id: 'HTTP-022',
    area: 'http',
    title: 'Apex and www counterpart name not observed in DNS',
    severities: ['informational'],
    summary: 'The other name of the apex and www pair has no address in DNS.',
  },
  {
    id: 'HTTP-023',
    area: 'http',
    title: 'Apex and www names observed answering separately',
    severities: ['informational'],
    summary:
      'The other name of the apex and www pair answers over HTTPS without redirecting to the scanned name.',
  },
  {
    id: 'COOKIE-001',
    area: 'cookie',
    title: 'Cookie flag not observed: Secure',
    severities: ['low'],
    summary: 'A cookie set over HTTPS has no Secure flag.',
  },
  {
    id: 'COOKIE-002',
    area: 'cookie',
    title: 'Cookie flag not observed: HttpOnly',
    severities: ['low'],
    summary: 'A cookie has no HttpOnly flag.',
  },
  {
    id: 'COOKIE-003',
    area: 'cookie',
    title: 'Cookie flag not observed: SameSite',
    severities: ['low'],
    summary: 'A cookie has no SameSite attribute.',
  },
  {
    id: 'COOKIE-004',
    area: 'cookie',
    title: 'Cookie observed with SameSite=None but without Secure',
    severities: ['low'],
    summary: 'A cookie sets SameSite=None without the Secure flag.',
  },
  {
    id: 'COOKIE-005',
    area: 'cookie',
    title: 'Cookie observed with a __Secure- prefix but without Secure',
    severities: ['low'],
    summary: 'A cookie named with the __Secure- prefix has no Secure flag.',
  },
  {
    id: 'COOKIE-006',
    area: 'cookie',
    title: 'Cookie observed with a __Host- prefix that breaks its rules',
    severities: ['low'],
    summary:
      'A cookie named with the __Host- prefix has no Secure flag, no Path=/, or sets a Domain.',
  },
  {
    id: 'TLS-001',
    area: 'tls',
    title: 'Certificate expiry date has passed',
    severities: ['high'],
    summary: 'The certificate expiry date is in the past.',
  },
  {
    id: 'TLS-002',
    area: 'tls',
    title: 'Certificate is close to its expiry date',
    severities: ['low', 'medium', 'high'],
    summary:
      'The certificate expires within 30 days: low up to 30 days, medium up to 14, high up to 7.',
  },
  {
    id: 'TLS-003',
    area: 'tls',
    title: 'Self-signed certificate observed',
    severities: ['medium'],
    summary: 'The certificate subject and issuer match, so it appears to be self-signed.',
  },
  {
    id: 'TLS-004',
    area: 'tls',
    title: 'Certificate does not list the scanned hostname',
    severities: ['medium'],
    summary: 'The certificate does not list the scanned name in its subject or alternative names.',
  },
  {
    id: 'TLS-005',
    area: 'tls',
    title: 'Certificate not trusted by the system certificate store',
    severities: ['medium'],
    summary:
      'The system certificate store did not trust the certificate, and no more specific finding already explains it.',
  },
  {
    id: 'TLS-006',
    area: 'tls',
    title: 'Outdated TLS protocol version accepted',
    severities: ['medium'],
    summary:
      'The server accepted a handshake pinned to TLS 1.0 or TLS 1.1. Checked only with --probe-legacy-tls.',
  },
  {
    id: 'TLS-007',
    area: 'tls',
    title: 'TLS 1.3 not observed as supported',
    severities: ['informational'],
    summary:
      'The server did not accept a handshake pinned to TLS 1.3. Checked only with --probe-legacy-tls.',
  },
  {
    id: 'TLS-008',
    area: 'tls',
    title: 'Certificate observed with a short RSA key',
    severities: ['medium'],
    summary: 'The certificate has an RSA key shorter than 2048 bits.',
  },
  {
    id: 'TLS-009',
    area: 'tls',
    title: 'Certificate observed with a weak signature algorithm',
    severities: ['medium'],
    summary: 'The certificate is signed with SHA-1 or MD5.',
  },
  {
    id: 'TLS-010',
    area: 'tls',
    title: 'HTTP/2 not observed as offered',
    severities: ['informational'],
    summary: 'The server did not choose HTTP/2 when it was offered during the TLS handshake.',
  },
  {
    id: 'TLS-011',
    area: 'tls',
    title: 'Certificate validity period observed above the CA/Browser Forum maximum',
    severities: ['informational'],
    summary:
      'The certificate was issued for longer than the maximum that applied on its issue date.',
  },
  {
    id: 'TLS-012',
    area: 'tls',
    title: 'Hostnames observed in public Certificate Transparency logs',
    severities: ['informational'],
    summary:
      'A crt.sh search, run only with --ct, found hostnames under the scanned domain in public certificates.',
  },
  {
    id: 'DNS-001',
    area: 'dns',
    title: 'SPF record not observed',
    severities: ['low'],
    summary: 'No SPF record was seen in the TXT records of the scanned name.',
  },
  {
    id: 'DNS-002',
    area: 'dns',
    title: 'DMARC record not observed',
    severities: ['low'],
    summary: 'No DMARC record was seen for the scanned name.',
  },
  {
    id: 'DNS-003',
    area: 'dns',
    title: 'CAA record not observed',
    severities: ['informational'],
    summary: 'No CAA record was seen for the scanned name or its parent domains.',
  },
  {
    id: 'DNS-004',
    area: 'dns',
    title: 'SPF record observed that allows any sender',
    severities: ['medium'],
    summary: 'The SPF record ends in +all, which permits any server to send mail for the domain.',
  },
  {
    id: 'DNS-005',
    area: 'dns',
    title: 'DMARC record observed with a monitoring-only policy',
    severities: ['informational'],
    summary:
      'The DMARC policy is p=none, which reports failures but asks receivers to take no action.',
  },
  {
    id: 'DNS-006',
    area: 'dns',
    title: 'SPF record observed without an enforcing policy',
    severities: ['low'],
    summary: 'The SPF record ends in ?all, or has neither an all mechanism nor a redirect.',
  },
  {
    id: 'DNS-007',
    area: 'dns',
    title: 'More than one SPF record observed',
    severities: ['low'],
    summary: 'The TXT records of the scanned name contain more than one SPF record.',
  },
  {
    id: 'DNS-008',
    area: 'dns',
    title: 'SPF record observed with more than 10 DNS lookups',
    severities: ['low'],
    summary:
      'The SPF record has more than 10 mechanisms that need a DNS lookup. Included records are not followed.',
  },
  {
    id: 'DNS-009',
    area: 'dns',
    title: 'DMARC record observed without a reporting address',
    severities: ['informational'],
    summary: 'The DMARC record has no rua tag, so no address receives aggregate reports.',
  },
  {
    id: 'DNS-010',
    area: 'dns',
    title: 'DMARC record observed with a partial pct',
    severities: ['low'],
    summary:
      'The DMARC record uses p=quarantine or p=reject with a pct below 100, so the policy applies to only part of the mail.',
  },
  {
    id: 'DNS-011',
    area: 'dns',
    title: 'DMARC record observed with a weaker subdomain policy',
    severities: ['low'],
    summary:
      'The DMARC sp tag sets a weaker policy for subdomains than the p tag sets for the domain.',
  },
  {
    id: 'DNS-012',
    area: 'dns',
    title: 'MTA-STS record not observed',
    severities: ['informational'],
    summary:
      'The scanned name has MX records that name a mail server, but no MTA-STS record was seen at _mta-sts on that name.',
  },
  {
    id: 'DNS-013',
    area: 'dns',
    title: 'TLS-RPT record not observed',
    severities: ['informational'],
    summary:
      'The scanned name has MX records that name a mail server, but no TLS-RPT record was seen at _smtp._tls on that name.',
  },
  {
    id: 'DNS-014',
    area: 'dns',
    title: 'MTA-STS or TLS-RPT record observed but malformed',
    severities: ['low'],
    summary:
      'An MTA-STS record has no valid id, or a TLS-RPT record has no valid mailto: or https: rua address.',
  },
  {
    id: 'DNS-015',
    area: 'dns',
    title: 'Wildcard DNS record observed',
    severities: ['informational'],
    summary:
      'A random name under the scanned name got an address in DNS, so a wildcard record appears to answer for names that were never published.',
  },
  {
    id: 'DNS-016',
    area: 'dns',
    title: 'MTA-STS policy file not observed',
    severities: ['informational'],
    summary:
      'A usable MTA-STS TXT record was seen, but the HTTPS policy file was not served successfully.',
  },
  {
    id: 'DNS-017',
    area: 'dns',
    title: 'MTA-STS policy file malformed',
    severities: ['low'],
    summary:
      'The MTA-STS policy file was served but required fields or values were missing or invalid.',
  },
  {
    id: 'TCP-001',
    area: 'tcp',
    title: 'TCP port <port> observed open',
    severities: ['informational'],
    summary: 'A port on the allowlist accepted a TCP connection.',
  },
  {
    id: 'TCP-002',
    area: 'tcp',
    title: '<service> port <port> observed open',
    severities: ['informational', 'low', 'medium'],
    summary:
      'A port for a sensitive service (FTP, Telnet, RDP, MySQL, PostgreSQL, Redis or MongoDB) accepted a TCP connection.',
  },
];
