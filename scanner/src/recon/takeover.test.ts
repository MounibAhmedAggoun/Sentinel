import dgram from 'node:dgram';
import dnsPacket from 'dns-packet';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createResolver } from '../dns/servers.js';
import {
  checkTakeover,
  filterScopedSubdomains,
  matchTakeoverProvider,
  type ReconDnsResolver,
} from './takeover.js';

function dnsErr(code: string): Error {
  return Object.assign(new Error(code), { code });
}

describe('matchTakeoverProvider', () => {
  it('matches exact and subdomain provider suffixes case-insensitively', () => {
    expect(matchTakeoverProvider('ORG.GITHUB.IO.')?.name).toBe('GitHub Pages');
    expect(matchTakeoverProvider('bucket.s3.amazonaws.com')?.name).toBe('Amazon S3');
    expect(matchTakeoverProvider('my-app.herokuapp.com')?.name).toBe('Heroku');
  });

  it('does not match lookalike domains', () => {
    expect(matchTakeoverProvider('evilgithub.io')).toBeNull();
    expect(matchTakeoverProvider('example.com')).toBeNull();
    expect(matchTakeoverProvider('')).toBeNull();
  });
});

describe('filterScopedSubdomains', () => {
  const scope = {
    include: ['example.com', '*.example.com'],
    exclude: ['admin.example.com'],
  };

  it('deduplicates, sorts, skips wildcards, and enforces scope rules', () => {
    const result = filterScopedSubdomains(
      [
        '*.example.com',
        'b.example.com',
        'A.EXAMPLE.COM.',
        'a.example.com',
        'admin.example.com',
        'other.example',
      ],
      scope,
    );

    expect(result).toEqual({
      inScope: ['a.example.com', 'b.example.com'],
      excluded: ['admin.example.com', 'other.example'],
    });
  });
});

describe('checkTakeover', () => {
  it('reports dangling CNAME targets and matching providers', async () => {
    const resolver: ReconDnsResolver = {
      resolveCname: vi.fn().mockResolvedValue(['old-docs.github.io.']),
      resolve4: vi.fn().mockRejectedValue(dnsErr('ENOTFOUND')),
      resolve6: vi.fn().mockRejectedValue(dnsErr('ENODATA')),
    };

    const result = await checkTakeover('docs.example.com', resolver);

    expect(result).toEqual({
      hostname: 'docs.example.com',
      cnameTargets: ['old-docs.github.io'],
      danglingTargets: ['old-docs.github.io'],
      matchedProviders: [{ target: 'old-docs.github.io', provider: 'GitHub Pages' }],
      error: null,
    });
  });

  it('does not mark a target dangling when lookup times out', async () => {
    const resolver: ReconDnsResolver = {
      resolveCname: vi.fn().mockResolvedValue(['old-docs.github.io']),
      resolve4: vi.fn().mockRejectedValue(dnsErr('ETIMEOUT')),
      resolve6: vi.fn().mockRejectedValue(dnsErr('ENODATA')),
    };

    const result = await checkTakeover('docs.example.com', resolver);

    expect(result.danglingTargets).toEqual([]);
    expect(result.matchedProviders).toEqual([]);
    expect(result.error).toEqual({ code: 'TIMEOUT', message: 'ETIMEOUT' });
  });

  it('treats missing CNAME as clean without error', async () => {
    const resolver: ReconDnsResolver = {
      resolveCname: vi.fn().mockRejectedValue(dnsErr('ENODATA')),
      resolve4: vi.fn(),
      resolve6: vi.fn(),
    };

    expect(await checkTakeover('example.com', resolver)).toEqual({
      hostname: 'example.com',
      cnameTargets: [],
      danglingTargets: [],
      matchedProviders: [],
      error: null,
    });
  });
});

describe('checkTakeover with a real UDP DNS server', () => {
  let socket: dgram.Socket;
  let server: string;

  beforeAll(async () => {
    socket = dgram.createSocket('udp4');
    socket.on('message', (message, remote) => {
      const query = dnsPacket.decode(message);
      const question = query.questions?.[0];
      if (question === undefined) return;
      const answers =
        question.name === 'stale.example.com' && question.type === 'CNAME'
          ? [
              {
                type: 'CNAME' as const,
                name: question.name,
                ttl: 60,
                class: 'IN' as const,
                data: 'unused.github.io',
              },
            ]
          : [];
      const flags =
        dnsPacket.RECURSION_AVAILABLE |
        (question.name === 'unused.github.io' ? 3 /* NXDOMAIN */ : 0);
      socket.send(
        dnsPacket.encode({
          type: 'response',
          id: query.id,
          flags,
          questions: query.questions,
          answers,
        }),
        remote.port,
        remote.address,
      );
    });
    await new Promise<void>((resolve) => socket.bind(0, '127.0.0.1', resolve));
    server = `127.0.0.1:${(socket.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => socket.close(() => resolve()));
  });

  it('detects a dangling provider CNAME over real UDP DNS', async () => {
    const resolver = createResolver([server]);
    const result = await checkTakeover('stale.example.com', resolver);

    expect(result.cnameTargets).toEqual(['unused.github.io']);
    expect(result.danglingTargets).toEqual(['unused.github.io']);
    expect(result.matchedProviders).toEqual([
      { target: 'unused.github.io', provider: 'GitHub Pages' },
    ]);
    expect(result.error).toBeNull();
  });
});
