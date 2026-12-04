import type { CtIssuer, CtResult } from './types.js';

/** The most names kept in the report. More are counted as truncated. */
export const MAX_NAMES = 1000;
const MAX_ISSUERS = 20;
const MAX_ISSUER_NAME = 200;

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * A plain hostname, with an optional leading "*." for a wildcard. Anything else
 * is dropped. The real data also holds email addresses and free text.
 */
function validHostname(name: string): boolean {
  if (name.length === 0 || name.length > 253) return false;
  const bare = name.startsWith('*.') ? name.slice(2) : name;
  return bare.split('.').every((label) => LABEL.test(label));
}

function inDomain(name: string, domain: string): boolean {
  const bare = name.startsWith('*.') ? name.slice(2) : name;
  return bare === domain || bare.endsWith(`.${domain}`);
}

export type ParsedCt = Pick<CtResult, 'names' | 'namesTruncated' | 'certificates' | 'issuers'>;

/**
 * Reads a crt.sh "output=json" body. Returns null when the body is not a JSON
 * array. Entries that are not objects, or have no name_value, are skipped.
 * One certificate can appear in several rows, so certificates are counted by
 * issuer and serial number.
 */
export function parseCrtSh(
  body: string,
  domain: string,
  maxNames: number = MAX_NAMES,
): ParsedCt | null {
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    return null;
  }
  if (!Array.isArray(data)) return null;

  const wanted = domain.toLowerCase();
  const names = new Set<string>();
  const seen = new Set<string>();
  const perIssuer = new Map<string, number>();

  for (const entry of data) {
    if (typeof entry !== 'object' || entry === null) continue;
    const row = entry as Record<string, unknown>;
    const nameValue = row['name_value'];
    if (typeof nameValue !== 'string') continue;

    let kept = false;
    for (const raw of nameValue.split('\n')) {
      const name = raw.trim().toLowerCase();
      if (validHostname(name) && inDomain(name, wanted)) {
        names.add(name);
        kept = true;
      }
    }
    if (!kept) continue;

    const issuerName = row['issuer_name'];
    const issuer =
      typeof issuerName === 'string' ? issuerName.slice(0, MAX_ISSUER_NAME) : 'unknown';
    const serial = row['serial_number'];
    const id = row['id'];
    const serialText =
      typeof serial === 'string' ? serial : typeof id === 'number' ? String(id) : '';
    const key = `${issuer}\n${serialText}`;
    if (seen.has(key)) continue;
    seen.add(key);
    perIssuer.set(issuer, (perIssuer.get(issuer) ?? 0) + 1);
  }

  const sorted = [...names].sort();
  const issuers: CtIssuer[] = [...perIssuer]
    .map(([name, certificates]) => ({ name, certificates }))
    .sort((a, b) => b.certificates - a.certificates || a.name.localeCompare(b.name))
    .slice(0, MAX_ISSUERS);

  return {
    names: sorted.slice(0, maxNames),
    namesTruncated: sorted.length > maxNames,
    certificates: seen.size,
    issuers,
  };
}
