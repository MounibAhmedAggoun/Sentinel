import type { ResolveResult } from '@sentinel/core';
import { describe, expect, it, vi } from 'vitest';
import { HttpRequestError, type RawResponse } from '../http/request.js';
import { fetchCt } from './fetch.js';

const ROWS = [
  {
    id: 1,
    issuer_name: 'C=US, O=Issuer A, CN=Issuer A CA',
    serial_number: '01',
    name_value: '*.example.com\nexample.com',
  },
  {
    id: 2,
    issuer_name: 'C=US, O=Issuer A, CN=Issuer A CA',
    serial_number: '02',
    name_value: 'dev.example.com\nuser@example.com',
  },
];

function answer(body: string, overrides: Partial<RawResponse> = {}): RawResponse {
  return { status: 200, headers: {}, remoteIp: '203.0.113.7', timingMs: 5, body, ...overrides };
}

function resolving(): (host: string) => Promise<ResolveResult> {
  return (host) => Promise.resolve({ allowed: true, hostname: host, ips: ['203.0.113.7'] });
}

describe('fetchCt', () => {
  it('makes no request for an IP address or a name without a registrable domain', async () => {
    const send = vi.fn();
    const resolve = vi.fn();

    expect(await fetchCt('93.184.216.34', { resolve, send })).toBeNull();
    expect(await fetchCt('::1', { resolve, send })).toBeNull();
    expect(await fetchCt('localhost', { resolve, send })).toBeNull();
    expect(send).not.toHaveBeenCalled();
    expect(resolve).not.toHaveBeenCalled();
  });

  it('asks crt.sh for the domain, with a body limit and a longer timeout', async () => {
    const send = vi.fn().mockResolvedValue(answer(JSON.stringify(ROWS)));

    await fetchCt('example.com', { resolve: resolving(), send });

    const url = send.mock.calls[0]?.[0] as URL;
    const options = send.mock.calls[0]?.[2] as { timeoutMs: number; maxBodyBytes: number };
    expect(url.protocol).toBe('https:');
    expect(url.hostname).toBe('crt.sh');
    expect(url.searchParams.get('q')).toBe('%.example.com');
    expect(url.searchParams.get('output')).toBe('json');
    expect(options.maxBodyBytes).toBe(8 * 1024 * 1024);
    expect(options.timeoutMs).toBe(30_000);
  });

  it('uses the timeout it is given', async () => {
    const send = vi.fn().mockResolvedValue(answer('[]'));

    await fetchCt('example.com', { resolve: resolving(), send, timeoutMs: 2000 });

    expect(send.mock.calls[0]?.[2]).toMatchObject({ timeoutMs: 2000 });
  });

  it('checks crt.sh with net-guard, not the scanned target', async () => {
    const send = vi.fn().mockResolvedValue(answer('[]'));
    const resolve = vi.fn(resolving());

    await fetchCt('example.com', { resolve, send });

    expect(resolve).toHaveBeenCalledWith('crt.sh', expect.anything());
    expect(resolve).not.toHaveBeenCalledWith('example.com', expect.anything());
  });

  it('searches the registrable domain when the target is a subdomain', async () => {
    const send = vi.fn().mockResolvedValue(answer('[]'));

    const result = await fetchCt('www.example.com', { resolve: resolving(), send });

    expect((send.mock.calls[0]?.[0] as URL).searchParams.get('q')).toBe('%.example.com');
    expect(result?.domain).toBe('example.com');
  });

  it('returns the names, certificates and issuers from a good answer', async () => {
    const send = vi.fn().mockResolvedValue(answer(JSON.stringify(ROWS)));

    const result = await fetchCt('example.com', { resolve: resolving(), send });

    expect(result).toEqual({
      domain: 'example.com',
      source: 'crt.sh',
      names: ['*.example.com', 'dev.example.com', 'example.com'],
      namesTruncated: false,
      certificates: 2,
      issuers: [{ name: 'C=US, O=Issuer A, CN=Issuer A CA', certificates: 2 }],
      error: null,
    });
  });

  it('returns an error and no names when crt.sh answers with a bad status', async () => {
    const send = vi.fn().mockResolvedValue(answer('Bad Gateway', { status: 502 }));

    const result = await fetchCt('example.com', { resolve: resolving(), send });

    expect(result?.error).toMatchObject({ code: 'BAD_STATUS' });
    expect(result?.names).toEqual([]);
    expect(send).toHaveBeenCalledTimes(2);
  });

  it('retries a transient crt.sh bad status and accepts the next answer', async () => {
    const send = vi
      .fn()
      .mockResolvedValueOnce(answer('Bad Gateway', { status: 502 }))
      .mockResolvedValueOnce(answer(JSON.stringify(ROWS)));

    const result = await fetchCt('example.com', { resolve: resolving(), send });

    expect(send).toHaveBeenCalledTimes(2);
    expect(result?.error).toBeNull();
    expect(result?.names).toContain('example.com');
  });

  it('returns an error when the answer was cut short', async () => {
    const send = vi.fn().mockResolvedValue(answer('[{"id":1', { truncated: true }));

    const result = await fetchCt('example.com', { resolve: resolving(), send });

    expect(result?.error).toMatchObject({ code: 'INCOMPLETE' });
    expect(result?.names).toEqual([]);
  });

  it('returns an error when the answer is not a JSON list', async () => {
    const send = vi.fn().mockResolvedValue(answer('<html>overloaded</html>'));

    const result = await fetchCt('example.com', { resolve: resolving(), send });

    expect(result?.error).toMatchObject({ code: 'BAD_RESPONSE' });
  });

  it('returns an error, and does not throw, when the request fails', async () => {
    const send = vi.fn().mockRejectedValue(new HttpRequestError('TIMEOUT', 'no response'));

    const result = await fetchCt('example.com', { resolve: resolving(), send });

    expect(result?.error).toMatchObject({ code: 'TIMEOUT' });
    expect(result?.names).toEqual([]);
  });

  it('returns an error when net-guard blocks the address of crt.sh', async () => {
    const send = vi.fn();
    const resolve = vi.fn().mockResolvedValue({ allowed: false, reason: 'blocked address' });

    const result = await fetchCt('example.com', { resolve, send });

    expect(result?.error).toMatchObject({ code: 'BLOCKED_TARGET', message: 'blocked address' });
    expect(send).not.toHaveBeenCalled();
  });
});
