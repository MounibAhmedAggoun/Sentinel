import { Resolver } from 'node:dns/promises';

export type DnsServersParse = { ok: true; servers: string[] } | { ok: false; error: string };

const MAX_SERVERS = 4;

/**
 * Checks the --dns-server list: IP addresses separated by commas, each with an
 * optional port. Node's own parser decides what is a valid address, so Sentinel
 * accepts exactly what Node does and rejects everything else.
 */
export function parseDnsServers(raw: string): DnsServersParse {
  const parts = raw.split(',').map((part) => part.trim());

  if (parts.some((part) => part === '')) {
    return { ok: false, error: 'DNS server list has an empty entry' };
  }
  if (parts.length > MAX_SERVERS) {
    return { ok: false, error: `use at most ${MAX_SERVERS} DNS servers` };
  }

  try {
    new Resolver().setServers(parts);
  } catch {
    return {
      ok: false,
      error:
        'DNS servers must be IP addresses, each with an optional port, e.g. 1.1.1.1,[::1]:5353',
    };
  }
  return { ok: true, servers: parts };
}

/** The resolver the DNS module uses: the given servers, or the system's when none are given. */
export function createResolver(servers?: readonly string[]): Resolver {
  const resolver = new Resolver({ timeout: 3000, tries: 2 });
  if (servers !== undefined) resolver.setServers([...servers]);
  return resolver;
}
