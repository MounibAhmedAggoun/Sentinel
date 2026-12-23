import { checkScope, type ScopeRules } from '@sentinel/core';
import { toDnsError } from '../dns/errors.js';
import type { DnsError } from '../dns/types.js';

export interface TakeoverProvider {
  name: string;
  cnameSuffixes: readonly string[];
}

/**
 * Curated CNAME suffixes commonly tied to third-party hosted services.
 * A dangling CNAME pointing at one of these is an observation worth checking,
 * not proof that the hostname can be claimed or is vulnerable.
 */
export const TAKEOVER_PROVIDERS: readonly TakeoverProvider[] = [
  { name: 'GitHub Pages', cnameSuffixes: ['github.io'] },
  { name: 'Amazon S3', cnameSuffixes: ['s3.amazonaws.com', 's3-website.amazonaws.com'] },
  { name: 'Heroku', cnameSuffixes: ['herokuapp.com', 'herokudns.com'] },
  { name: 'Azure App Service', cnameSuffixes: ['azurewebsites.net'] },
  { name: 'CloudFront', cnameSuffixes: ['cloudfront.net'] },
  { name: 'Netlify', cnameSuffixes: ['netlify.app'] },
  { name: 'Vercel', cnameSuffixes: ['vercel-dns.com', 'vercel.app'] },
  { name: 'Fastly', cnameSuffixes: ['fastly.net'] },
  { name: 'GitLab Pages', cnameSuffixes: ['gitlab.io'] },
  { name: 'Bitbucket Pages', cnameSuffixes: ['bitbucket.io'] },
  { name: 'Surge', cnameSuffixes: ['surge.sh'] },
  { name: 'Ghost', cnameSuffixes: ['ghost.io'] },
  { name: 'Zendesk', cnameSuffixes: ['zendesk.com'] },
  { name: 'Shopify', cnameSuffixes: ['myshopify.com'] },
];

function stripTrailingDot(hostname: string): string {
  return hostname.endsWith('.') ? hostname.slice(0, -1) : hostname;
}

/** Matches a CNAME target against the known hosted-service suffixes. Pure. */
export function matchTakeoverProvider(cnameTarget: string): TakeoverProvider | null {
  const normalized = stripTrailingDot(cnameTarget.trim().toLowerCase());
  if (normalized === '') return null;

  for (const provider of TAKEOVER_PROVIDERS) {
    for (const suffix of provider.cnameSuffixes) {
      if (normalized === suffix || normalized.endsWith(`.${suffix}`)) return provider;
    }
  }
  return null;
}

export interface ScopedSubdomains {
  /** Unique, sorted, non-wildcard hostnames allowed by scope. */
  inScope: string[];
  /** Unique, sorted, non-wildcard hostnames excluded by scope. */
  excluded: string[];
}

/**
 * Filters discovered hostnames (for example from `--ct`) against scope rules.
 * Wildcard entries (`*.example.com`) are skipped because they are not concrete hosts.
 */
export function filterScopedSubdomains(
  names: readonly string[],
  scope: ScopeRules,
): ScopedSubdomains {
  const unique = [
    ...new Set(
      names
        .map((name) => stripTrailingDot(name.trim().toLowerCase()))
        .filter((name) => name !== '' && !name.includes('*')),
    ),
  ].sort();

  const inScope: string[] = [];
  const excluded: string[] = [];
  for (const name of unique) {
    if (checkScope(name, scope).allowed) inScope.push(name);
    else excluded.push(name);
  }
  return { inScope, excluded };
}

export interface ReconDnsResolver {
  resolveCname(hostname: string): Promise<string[]>;
  resolve4(hostname: string): Promise<string[]>;
  resolve6(hostname: string): Promise<string[]>;
}

export interface TakeoverCheckResult {
  hostname: string;
  cnameTargets: string[];
  /** True only when a CNAME target returned NXDOMAIN/NODATA for both A and AAAA. */
  danglingTargets: string[];
  /** Hosted-service providers matched by any dangling CNAME target. */
  matchedProviders: { target: string; provider: string }[];
  error: DnsError | null;
}

function isAbsent(error: DnsError): boolean {
  return error.code === 'NXDOMAIN' || error.code === 'NODATA';
}

async function hasAddress(
  target: string,
  resolver: ReconDnsResolver,
): Promise<{ hasAny: boolean; error: DnsError | null }> {
  const [v4, v6] = await Promise.allSettled([resolver.resolve4(target), resolver.resolve6(target)]);
  if (
    (v4.status === 'fulfilled' && v4.value.length > 0) ||
    (v6.status === 'fulfilled' && v6.value.length > 0)
  ) {
    return { hasAny: true, error: null };
  }
  const e4 = v4.status === 'rejected' ? toDnsError(v4.reason) : null;
  const e6 = v6.status === 'rejected' ? toDnsError(v6.reason) : null;
  if (e4 !== null && !isAbsent(e4)) return { hasAny: false, error: e4 };
  if (e6 !== null && !isAbsent(e6)) return { hasAny: false, error: e6 };
  return { hasAny: false, error: null };
}

/**
 * Checks one hostname's CNAME records for dangling targets and known hosted-service
 * suffixes. Transient DNS failures (TIMEOUT, SERVFAIL) are reported as errors and
 * never treated as dangling.
 */
export async function checkTakeover(
  hostname: string,
  resolver: ReconDnsResolver,
): Promise<TakeoverCheckResult> {
  let cnames: string[];
  try {
    cnames = (await resolver.resolveCname(hostname)).map((target) =>
      stripTrailingDot(target.trim().toLowerCase()),
    );
  } catch (err) {
    const dnsError = toDnsError(err);
    if (isAbsent(dnsError)) {
      return {
        hostname,
        cnameTargets: [],
        danglingTargets: [],
        matchedProviders: [],
        error: null,
      };
    }
    return {
      hostname,
      cnameTargets: [],
      danglingTargets: [],
      matchedProviders: [],
      error: dnsError,
    };
  }

  const danglingTargets: string[] = [];
  const matchedProviders: { target: string; provider: string }[] = [];
  let firstError: DnsError | null = null;

  for (const target of cnames) {
    const addr = await hasAddress(target, resolver);
    if (addr.error !== null) {
      if (firstError === null) firstError = addr.error;
      continue;
    }
    if (!addr.hasAny) {
      danglingTargets.push(target);
      const provider = matchTakeoverProvider(target);
      if (provider !== null) matchedProviders.push({ target, provider: provider.name });
    }
  }

  return {
    hostname,
    cnameTargets: cnames,
    danglingTargets,
    matchedProviders,
    error: firstError,
  };
}
