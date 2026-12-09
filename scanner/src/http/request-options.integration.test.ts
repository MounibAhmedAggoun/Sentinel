import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { fetchHttp } from './fetch.js';

let server: http.Server;
let base: string;
const seen: { url: string; userAgent: string | undefined }[] = [];

beforeAll(async () => {
  server = http.createServer((req, res) => {
    seen.push({ url: req.url ?? '', userAgent: req.headers['user-agent'] });
    const redirect = (to: string): void => {
      res.writeHead(302, { location: to });
      res.end();
    };
    switch (req.url) {
      case '/ok':
        res.writeHead(200);
        res.end('hello');
        break;
      case '/r1':
        redirect('/r2');
        break;
      case '/r2':
        redirect('/ok');
        break;
      case '/c1':
        redirect('/c2');
        break;
      case '/c2':
        redirect('/c3');
        break;
      case '/c3':
        redirect('/ok');
        break;
      default:
        res.writeHead(404);
        res.end();
    }
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(() => {
  seen.length = 0;
});

// The mock server is on loopback, so these tests need allowPrivate.
const local = { allowPrivate: true };

describe('user agent, against a real local server', () => {
  it('sends the Sentinel user agent by default', async () => {
    await fetchHttp(`${base}/ok`, local);

    expect(seen).toHaveLength(1);
    expect(seen[0]?.userAgent).toMatch(/^Sentinel\/\S+ \(authorized security scanner\)$/);
  });

  it('sends the given user agent instead', async () => {
    await fetchHttp(`${base}/ok`, { ...local, userAgent: 'MyProgram-tester/1.0' });

    expect(seen[0]?.userAgent).toBe('MyProgram-tester/1.0');
  });

  it('sends the given user agent on every request of a redirect chain', async () => {
    const result = await fetchHttp(`${base}/r1`, { ...local, userAgent: 'MyProgram-tester/1.0' });

    expect(result.hops.map((hop) => hop.status)).toEqual([302, 302, 200]);
    expect(seen.map((request) => request.url)).toEqual(['/r1', '/r2', '/ok']);
    expect(seen.every((request) => request.userAgent === 'MyProgram-tester/1.0')).toBe(true);
  });
});

describe('redirect limit, against a real local server', () => {
  it('follows a chain of three redirects with the default limit', async () => {
    const result = await fetchHttp(`${base}/c1`, local);

    expect(result.error).toBeNull();
    expect(result.hops.map((hop) => hop.status)).toEqual([302, 302, 302, 200]);
  });

  it('follows exactly as many redirects as the limit allows', async () => {
    const result = await fetchHttp(`${base}/c1`, { ...local, maxRedirects: 3 });

    expect(result.error).toBeNull();
    expect(result.hops).toHaveLength(4);
    expect(result.finalUrl).toBe(`${base}/ok`);
  });

  it('stops with an error when the chain is longer than the limit', async () => {
    const result = await fetchHttp(`${base}/c1`, { ...local, maxRedirects: 2 });

    expect(result.error).toMatchObject({ code: 'TOO_MANY_REDIRECTS' });
    expect(result.hops.map((hop) => hop.status)).toEqual([302, 302, 302]);
    expect(seen.map((request) => request.url)).toEqual(['/c1', '/c2', '/c3']);
  });

  it('with a limit of 1, follows one redirect and stops at the second', async () => {
    const result = await fetchHttp(`${base}/r1`, { ...local, maxRedirects: 1 });

    expect(result.error).toMatchObject({ code: 'TOO_MANY_REDIRECTS' });
    expect(seen.map((request) => request.url)).toEqual(['/r1', '/r2']);
  });
});
