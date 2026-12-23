import { registrableDomain } from '../dns/domain.js';
import { resolve4, resolve6, resolveCname } from 'node:dns/promises';
import { fetchHttp, type FetchOptions } from './fetch.js';
import type { CounterpartResult } from './types.js';

/** The reason core's resolveTarget gives for a name that does not exist in DNS. */
const NOT_RESOLVED = 'hostname did not resolve';

export async function findDanglingCnameTargets(hostname: string): Promise<string[]> {
  let targets: string[];
  try {
    targets = await resolveCname(hostname);
  } catch {
    return [];
  }
  for (const target of targets) {
    const [ipv4, ipv6] = await Promise.all([
      resolve4(target).catch(() => []),
      resolve6(target).catch(() => []),
    ]);
    if (ipv4.length > 0 || ipv6.length > 0) return [];
  }
  return targets;
}

/**
 * The other name of an apex and www pair: "www." added to the registrable
 * domain, or removed from it. Null for IP addresses, single-label names, and
 * any other name such as "mail.example.com".
 */
export function counterpartName(target: string): string | null {
  const name = target.toLowerCase();
  const base = registrableDomain(name);
  if (base === null) return null;
  if (name === base) return `www.${base}`;
  if (name === `www.${base}`) return base;
  return null;
}

/**
 * Makes one HTTPS request to the other name of an apex and www pair, with the
 * same address checks and redirect handling as every other request. Returns
 * null when the target has no counterpart.
 */
export async function fetchCounterpart(
  target: string,
  options: FetchOptions = {},
): Promise<CounterpartResult | null> {
  const hostname = counterpartName(target);
  if (hostname === null) return null;

  const { danglingCnameTargets = findDanglingCnameTargets, ...fetchOptions } = options;
  const dangling = await danglingCnameTargets(hostname);
  const http = await fetchHttp(`https://${hostname}/`, fetchOptions);
  if (http.error?.code === 'BLOCKED_TARGET' && http.error.message === NOT_RESOLVED) {
    return { hostname, resolves: false, danglingCnameTargets: dangling, http: null };
  }
  return { hostname, resolves: true, danglingCnameTargets: dangling, http };
}
