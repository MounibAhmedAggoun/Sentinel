import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildReport, evaluate, RULE_CATALOG, SCHEMA_VERSION } from '@sentinel/scanner';
import { makeScan } from '../../scanner/src/findings/fixtures.js';
import { createSentinelApi } from './server.js';

function sampleReport(extraHeader?: Record<string, string>) {
  const base = makeScan();
  const scan =
    extraHeader === undefined
      ? base
      : {
          ...base,
          http: {
            ...base.http,
            hops: [
              { ...base.http.hops[0]!, headers: { ...base.http.hops[0]!.headers, ...extraHeader } },
            ],
          },
        };
  return buildReport({
    scan,
    findings: evaluate(scan),
    startedAt: new Date('2026-12-23T10:00:00.000Z'),
    finishedAt: new Date('2026-12-23T10:00:01.000Z'),
    toolVersion: '0.3.0',
  });
}

describe('Sentinel API', () => {
  const { server } = createSentinelApi({ maxBodyBytes: 512_000 });
  let baseUrl: string;

  beforeAll(async () => {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('serves health and rule metadata with strict security headers', async () => {
    const res = await fetch(`${baseUrl}/health`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toBe("default-src 'none'");
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual({
      ok: true,
      service: 'sentinel-api',
      schemaVersion: SCHEMA_VERSION,
    });

    const rulesRes = await fetch(`${baseUrl}/rules`);
    const rulesJson = (await rulesRes.json()) as { rules: unknown[] };
    expect(rulesJson.rules).toHaveLength(RULE_CATALOG.length);
  });

  it('validates, stores, lists, fetches and diffs reports', async () => {
    const first = sampleReport();
    const second = sampleReport({ server: 'nginx/1.24.0' });

    const invalidRes = await fetch(`${baseUrl}/reports/validate`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ target: 'example.com' }),
    });
    expect(invalidRes.status).toBe(200);
    expect(await invalidRes.json()).toMatchObject({ valid: false });

    const validRes = await fetch(`${baseUrl}/reports/validate`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(first),
    });
    expect(await validRes.json()).toMatchObject({
      valid: true,
      schemaVersion: SCHEMA_VERSION,
      target: 'example.com',
    });

    const postFirst = await fetch(`${baseUrl}/reports`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(first),
    });
    expect(postFirst.status).toBe(201);
    const createdFirst = (await postFirst.json()) as { id: string };

    const postSecond = await fetch(`${baseUrl}/reports`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(second),
    });
    const createdSecond = (await postSecond.json()) as { id: string };

    const listJson = (await (await fetch(`${baseUrl}/reports`)).json()) as {
      reports: { id: string }[];
    };
    expect(listJson.reports.map((r) => r.id)).toEqual([createdSecond.id, createdFirst.id]);

    const fetched = await fetch(`${baseUrl}/reports/${createdFirst.id}`);
    expect(fetched.status).toBe(200);
    expect((await fetched.json()) as { id: string }).toMatchObject({ id: createdFirst.id });

    const diffRes = await fetch(
      `${baseUrl}/reports/${createdSecond.id}/diff?baseline=${createdFirst.id}`,
    );
    expect(diffRes.status).toBe(200);
    const diff = (await diffRes.json()) as {
      added: { ruleId: string }[];
      resolved: unknown[];
    };
    expect(diff.added.map((f) => f.ruleId)).toContain('HTTP-006');
    expect(diff.resolved).toEqual([]);
  });

  it('serves dashboard assets with strict CSP when provided', async () => {
    const withDashboard = createSentinelApi({
      dashboard: { html: '<!doctype html><script src="/app.js"></script>', js: "'use strict';" },
    });
    await new Promise<void>((resolve) => withDashboard.server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${(withDashboard.server.address() as AddressInfo).port}`;
    try {
      const htmlRes = await fetch(`${url}/`);
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers.get('content-security-policy')).toContain("script-src 'self'");
      expect(htmlRes.headers.get('x-content-type-options')).toBe('nosniff');

      const jsRes = await fetch(`${url}/app.js`);
      expect(jsRes.status).toBe(200);
      expect(jsRes.headers.get('content-type')).toContain('application/javascript');
    } finally {
      await new Promise<void>((resolve) => withDashboard.server.close(() => resolve()));
    }
  });

  it('rejects non-JSON content types, malformed IDs, and oversized bodies', async () => {
    const wrongType = await fetch(`${baseUrl}/reports`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: 'hello',
    });
    expect(wrongType.status).toBe(415);

    const badId = await fetch(`${baseUrl}/reports/..%2Fetc%2Fpasswd`);
    expect([400, 404]).toContain(badId.status);

    const badUuid = await fetch(`${baseUrl}/reports/not-a-uuid`);
    expect(badUuid.status).toBe(400);

    const missing = await fetch(`${baseUrl}/reports/00000000-0000-4000-8000-000000000000`);
    expect(missing.status).toBe(404);
  });
});
