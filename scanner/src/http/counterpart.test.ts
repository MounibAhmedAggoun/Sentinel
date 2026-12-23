import type { ResolveResult } from '@sentinel/core';
import { describe, expect, it, vi } from 'vitest';
import { counterpartName, fetchCounterpart } from './counterpart.js';
import { HttpRequestError, type RawResponse } from './request.js';

const OK: RawResponse = { status: 200, headers: {}, remoteIp: '93.184.216.34', timingMs: 5 };

function resolving(): (host: string) => Promise<ResolveResult> {
  return (host) => Promise.resolve({ allowed: true, hostname: host, ips: ['93.184.216.34'] });
}

describe('counterpartName', () => {
  it.each([
    ['example.com', 'www.example.com'],
    ['www.example.com', 'example.com'],
    ['EXAMPLE.COM', 'www.example.com'],
    ['example.co.uk', 'www.example.co.uk'],
    ['www.example.co.uk', 'example.co.uk'],
  ])('maps %s to %s', (target, expected) => {
    expect(counterpartName(target)).toBe(expected);
  });

  it.each(['mail.example.com', 'www.mail.example.com', '93.184.216.34', '::1', 'localhost'])(
    'gives no counterpart for %s',
    (target) => {
      expect(counterpartName(target)).toBeNull();
    },
  );
});

describe('fetchCounterpart', () => {
  it('makes no request when the target has no counterpart', async () => {
    const send = vi.fn();
    const resolve = vi.fn();

    expect(await fetchCounterpart('93.184.216.34', { resolve, send })).toBeNull();
    expect(send).not.toHaveBeenCalled();
    expect(resolve).not.toHaveBeenCalled();
  });

  it('requests the other name over HTTPS and returns its result', async () => {
    const send = vi.fn().mockResolvedValue(OK);
    const resolve = vi.fn(resolving());

    const result = await fetchCounterpart('example.com', { resolve, send });

    expect(result).toMatchObject({ hostname: 'www.example.com', resolves: true });
    expect(result?.http?.hops).toHaveLength(1);
    expect(result?.http?.hops[0]?.url).toBe('https://www.example.com/');
    expect(resolve).toHaveBeenCalledWith('www.example.com', expect.anything());
  });

  it('reports a name that does not exist in DNS as not resolving, with no HTTP result', async () => {
    const send = vi.fn();
    const resolve = vi
      .fn()
      .mockResolvedValue({ allowed: false, reason: 'hostname did not resolve' });

    const result = await fetchCounterpart('example.com', { resolve, send });

    expect(result).toEqual({
      hostname: 'www.example.com',
      resolves: false,
      danglingCnameTargets: [],
      http: null,
    });
    expect(send).not.toHaveBeenCalled();
  });

  it('keeps dangling CNAME targets on a counterpart that does not resolve', async () => {
    const send = vi.fn();
    const resolve = vi
      .fn()
      .mockResolvedValue({ allowed: false, reason: 'hostname did not resolve' });

    const result = await fetchCounterpart('example.com', {
      resolve,
      send,
      danglingCnameTargets: async () => ['missing.example.net'],
    });

    expect(result).toEqual({
      hostname: 'www.example.com',
      resolves: false,
      danglingCnameTargets: ['missing.example.net'],
      http: null,
    });
  });

  it('does not call a blocked address "not resolving"', async () => {
    const resolve = vi.fn().mockResolvedValue({
      allowed: false,
      reason: 'www.example.com resolves to 10.0.0.1: private address',
    });

    const result = await fetchCounterpart('example.com', { resolve, send: vi.fn() });

    expect(result?.resolves).toBe(true);
    expect(result?.http?.error).toMatchObject({ code: 'BLOCKED_TARGET' });
  });

  it('keeps a failed request as an error on a name that does resolve', async () => {
    const send = vi.fn().mockRejectedValue(new HttpRequestError('TIMEOUT', 'slow'));

    const result = await fetchCounterpart('example.com', { resolve: resolving(), send });

    expect(result?.resolves).toBe(true);
    expect(result?.http?.error).toMatchObject({ code: 'TIMEOUT', message: 'slow' });
  });

  it('follows a redirect and keeps both hops', async () => {
    const send = vi
      .fn()
      .mockResolvedValueOnce({ ...OK, status: 301, headers: { location: 'https://example.com/' } })
      .mockResolvedValueOnce(OK);

    const result = await fetchCounterpart('example.com', { resolve: resolving(), send });

    expect(result?.http?.hops.map((hop) => hop.status)).toEqual([301, 200]);
    expect(result?.http?.finalUrl).toBe('https://example.com/');
  });

  // Real DNS: the .invalid top-level name is reserved and never resolves. This is the
  // check that core's "hostname did not resolve" reason still matches what we compare.
  it('treats a real, non-existent name as not resolving (real DNS)', async () => {
    const result = await fetchCounterpart('sentinel-test.invalid');

    expect(result).toEqual({
      hostname: 'www.sentinel-test.invalid',
      resolves: false,
      danglingCnameTargets: [],
      http: null,
    });
  }, 20_000);
});
