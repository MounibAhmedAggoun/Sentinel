import { readFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { HttpRequestError, requestOnce } from './request.js';

describe('requestOnce', () => {
  it('maps a synchronous request-building error to INVALID_URL', async () => {
    // A real URL object encodes illegal characters, so use a URL-like object
    // whose path contains a raw space, which Node rejects while building the request.
    const badUrl = {
      protocol: 'http:',
      hostname: 'example.com',
      port: '',
      pathname: '/bad path',
      search: '',
    } as unknown as URL;

    const outcome = await requestOnce(badUrl, '127.0.0.1', { timeoutMs: 1000 }).catch(
      (err: unknown) => err,
    );

    expect(outcome).toBeInstanceOf(HttpRequestError);
    expect(outcome).toMatchObject({ code: 'INVALID_URL' });
  });

  it('sends a User-Agent that carries the scanner package version', async () => {
    let userAgent: string | undefined;
    const server = http.createServer((req, res) => {
      userAgent = req.headers['user-agent'];
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

    try {
      const { port } = server.address() as AddressInfo;
      await requestOnce(new URL(`http://127.0.0.1:${port}/`), '127.0.0.1', { timeoutMs: 2000 });
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }

    const packageJsonPath = fileURLToPath(new URL('../../package.json', import.meta.url));
    const pkg = JSON.parse(readFileSync(packageJsonPath, 'utf8')) as { version: string };

    expect(userAgent).toBe(`Sentinel/${pkg.version} (authorized security scanner)`);
  });

  async function withServer(
    handler: http.RequestListener,
    run: (url: URL) => Promise<void>,
  ): Promise<void> {
    const server = http.createServer(handler);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      await run(new URL(`http://127.0.0.1:${port}/`));
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  }

  it('does not read the body unless a limit is given', async () => {
    await withServer(
      (_req, res) => {
        res.end('hello');
      },
      async (url) => {
        const response = await requestOnce(url, '127.0.0.1', { timeoutMs: 2000 });

        expect(response.body).toBeUndefined();
        expect(response.truncated).toBeUndefined();
      },
    );
  });

  it('reads a short body in full when a limit is given', async () => {
    await withServer(
      (_req, res) => {
        res.end('Contact: mailto:security@example.com\n');
      },
      async (url) => {
        const response = await requestOnce(url, '127.0.0.1', {
          timeoutMs: 2000,
          maxBodyBytes: 1000,
        });

        expect(response.body).toBe('Contact: mailto:security@example.com\n');
        expect(response.truncated).toBe(false);
      },
    );
  });

  it('stops reading at the size limit', async () => {
    await withServer(
      (_req, res) => {
        res.end('x'.repeat(100_000));
      },
      async (url) => {
        const response = await requestOnce(url, '127.0.0.1', {
          timeoutMs: 2000,
          maxBodyBytes: 100,
        });

        expect(response.body).toHaveLength(100);
        expect(response.truncated).toBe(true);
      },
    );
  });

  it('returns what it has when the body never finishes', async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(200);
        res.write('partial');
      },
      async (url) => {
        const response = await requestOnce(url, '127.0.0.1', {
          timeoutMs: 300,
          maxBodyBytes: 1000,
        });

        expect(response.body).toBe('partial');
        expect(response.truncated).toBe(true);
      },
    );
  });
});
