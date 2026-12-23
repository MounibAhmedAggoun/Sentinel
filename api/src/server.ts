import http from 'node:http';
import { reportSchema, RULE_CATALOG, SCHEMA_VERSION } from '@sentinel/scanner';
import { diffReports, ReportStore } from './store.js';

const MAX_BODY_BYTES = 1024 * 1024;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface SentinelApiOptions {
  store?: ReportStore | undefined;
  maxBodyBytes?: number | undefined;
  /** Optional static dashboard assets (HTML + JS served with strict CSP). */
  dashboard?: { html: string; js: string } | undefined;
}

function setSecurityHeaders(response: http.ServerResponse, csp = "default-src 'none'"): void {
  response.setHeader('Content-Security-Policy', csp);
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('X-Frame-Options', 'DENY');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Cache-Control', 'no-store');
}

function sendJson(response: http.ServerResponse, status: number, body: unknown): void {
  setSecurityHeaders(response);
  response.statusCode = status;
  response.setHeader('Content-Type', 'application/json; charset=utf-8');
  response.end(`${JSON.stringify(body)}\n`);
}

function readJsonBody(
  request: http.IncomingMessage,
  maxBytes: number,
): Promise<{ ok: true; value: unknown } | { ok: false; status: number; error: string }> {
  const contentType = request.headers['content-type'] ?? '';
  if (!contentType.toLowerCase().includes('application/json')) {
    return Promise.resolve({
      ok: false,
      status: 415,
      error: 'Content-Type must be application/json',
    });
  }

  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;

    const finish = (
      result: { ok: true; value: unknown } | { ok: false; status: number; error: string },
    ) => {
      if (done) return;
      done = true;
      resolve(result);
    };

    request.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        finish({ ok: false, status: 413, error: 'request body exceeds size limit' });
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('error', () => finish({ ok: false, status: 400, error: 'failed to read body' }));
    request.on('end', () => {
      if (done) return;
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        finish({ ok: true, value: JSON.parse(text) });
      } catch {
        finish({ ok: false, status: 400, error: 'request body is not valid JSON' });
      }
    });
  });
}

function formatIssues(issues: readonly { path: PropertyKey[]; message: string }[]): string[] {
  return issues
    .slice(0, 10)
    .map((issue) => `${issue.path.map(String).join('.') || '(root)'}: ${issue.message}`);
}

/**
 * Creates a hardened, read/ingest HTTP server for Sentinel reports.
 * Intentionally does NOT expose an unauthenticated outbound scan endpoint.
 */
export function createSentinelApi(options: SentinelApiOptions = {}): {
  server: http.Server;
  store: ReportStore;
} {
  const store = options.store ?? new ReportStore();
  const maxBodyBytes = options.maxBodyBytes ?? MAX_BODY_BYTES;
  const dashboard = options.dashboard;

  const server = http.createServer(async (request, response) => {
    const method = request.method ?? 'GET';
    const url = new URL(request.url ?? '/', 'http://127.0.0.1');
    const pathname = url.pathname;

    if (method === 'GET' && dashboard !== undefined && pathname === '/') {
      setSecurityHeaders(
        response,
        "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
      );
      response.statusCode = 200;
      response.setHeader('Content-Type', 'text/html; charset=utf-8');
      response.end(dashboard.html);
      return;
    }

    if (method === 'GET' && dashboard !== undefined && pathname === '/app.js') {
      setSecurityHeaders(response);
      response.statusCode = 200;
      response.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      response.end(dashboard.js);
      return;
    }

    if (method === 'GET' && pathname === '/health') {
      sendJson(response, 200, {
        ok: true,
        service: 'sentinel-api',
        schemaVersion: SCHEMA_VERSION,
      });
      return;
    }

    if (method === 'GET' && pathname === '/rules') {
      sendJson(response, 200, { rules: RULE_CATALOG });
      return;
    }

    if (method === 'GET' && pathname === '/reports') {
      sendJson(response, 200, { reports: store.list() });
      return;
    }

    if (method === 'POST' && pathname === '/reports/validate') {
      const body = await readJsonBody(request, maxBodyBytes);
      if (!body.ok) {
        sendJson(response, body.status, { error: body.error });
        return;
      }
      const parsed = reportSchema.safeParse(body.value);
      if (!parsed.success) {
        sendJson(response, 200, { valid: false, issues: formatIssues(parsed.error.issues) });
        return;
      }
      sendJson(response, 200, {
        valid: true,
        schemaVersion: parsed.data.schemaVersion,
        target: parsed.data.target,
        findingsCount: parsed.data.findings.length,
        errorsCount: parsed.data.errors.length,
      });
      return;
    }

    if (method === 'POST' && pathname === '/reports') {
      const body = await readJsonBody(request, maxBodyBytes);
      if (!body.ok) {
        sendJson(response, body.status, { error: body.error });
        return;
      }
      const parsed = reportSchema.safeParse(body.value);
      if (!parsed.success) {
        sendJson(response, 400, {
          error: 'invalid report',
          issues: formatIssues(parsed.error.issues),
        });
        return;
      }
      const stored = store.add(parsed.data);
      sendJson(response, 201, { id: stored.id, summary: stored.summary });
      return;
    }

    const diffMatch = /^\/reports\/([^/]+)\/diff$/.exec(pathname);
    if (method === 'GET' && diffMatch?.[1] !== undefined) {
      const currentId = diffMatch[1];
      const baselineId = url.searchParams.get('baseline') ?? '';
      if (!UUID_PATTERN.test(currentId) || !UUID_PATTERN.test(baselineId)) {
        sendJson(response, 400, { error: 'invalid report id' });
        return;
      }
      const current = store.get(currentId);
      const baseline = store.get(baselineId);
      if (current === null || baseline === null) {
        sendJson(response, 404, { error: 'report not found' });
        return;
      }
      sendJson(response, 200, diffReports(current, baseline));
      return;
    }

    const reportMatch = /^\/reports\/([^/]+)$/.exec(pathname);
    if (method === 'GET' && reportMatch?.[1] !== undefined) {
      const id = reportMatch[1];
      if (!UUID_PATTERN.test(id)) {
        sendJson(response, 400, { error: 'invalid report id' });
        return;
      }
      const stored = store.get(id);
      if (stored === null) {
        sendJson(response, 404, { error: 'report not found' });
        return;
      }
      sendJson(response, 200, stored);
      return;
    }

    sendJson(response, 404, { error: 'not found' });
  });

  return { server, store };
}
