import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import { SCANNER_VERSION } from '../version.js';
import type { HttpErrorCode } from './types.js';

export class HttpRequestError extends Error {
  readonly code: HttpErrorCode;

  constructor(code: HttpErrorCode, message: string) {
    super(message);
    this.name = 'HttpRequestError';
    this.code = code;
  }
}

export interface RawResponse {
  status: number;
  headers: Record<string, string | string[]>;
  remoteIp: string;
  timingMs: number;
  /** Only set when a body was asked for (maxBodyBytes). At most that many bytes, read as UTF-8. */
  body?: string;
  /** Only set when a body was asked for. True when the body was longer than the limit or too slow. */
  truncated?: boolean;
}

const TLS_ERROR = /^(ERR_TLS|ERR_SSL|CERT_|UNABLE_TO_|SELF_SIGNED|DEPTH_ZERO|HOSTNAME_MISMATCH)/;

function toHttpError(err: unknown): HttpRequestError {
  if (err instanceof HttpRequestError) return err;
  const code = (err as { code?: unknown } | null)?.code;
  const message = err instanceof Error ? err.message : 'unknown error';
  if (typeof code === 'string') {
    if (TLS_ERROR.test(code)) return new HttpRequestError('TLS_ERROR', message);
    if (code === 'ETIMEDOUT') return new HttpRequestError('TIMEOUT', message);
    if (code.startsWith('E')) return new HttpRequestError('CONNECTION_FAILED', message);
  }
  return new HttpRequestError('UNKNOWN', message);
}

/**
 * Sends one GET request to a pre-validated IP. The hostname is only used for the
 * Host header and TLS name check, never for a new DNS lookup (prevents DNS rebinding).
 * Only the headers are read, unless maxBodyBytes is set. Then at most that many
 * bytes of the body are read too, and the rest is never downloaded.
 */
export function requestOnce(
  url: URL,
  ip: string,
  options: { timeoutMs: number; maxBodyBytes?: number; userAgent?: string },
): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    let timer: NodeJS.Timeout | undefined;

    // Node can throw synchronously while building the request (for example on
    // illegal characters in the path). Map that to a structured error too.
    try {
      const started = performance.now();
      const family = ip.includes(':') ? 6 : 4;

      // Answer on the next tick. A synchronous answer lets an unreachable
      // address fail before Node has finished setting up the socket.
      const pinnedLookup: LookupFunction = (_hostname, lookupOptions, callback) => {
        process.nextTick(() => {
          if (lookupOptions.all) callback(null, [{ address: ip, family }]);
          else callback(null, ip, family);
        });
      };

      const isHttps = url.protocol === 'https:';
      const transport = isHttps ? https : http;

      const req = transport.request(
        {
          host: url.hostname.replace(/^\[|\]$/g, ''),
          port: url.port === '' ? (isHttps ? 443 : 80) : Number(url.port),
          path: url.pathname + url.search,
          method: 'GET',
          lookup: pinnedLookup,
          agent: false,
          headers: {
            'user-agent':
              options.userAgent ?? `Sentinel/${SCANNER_VERSION} (authorized security scanner)`,
            accept: '*/*',
            connection: 'close',
          },
        },
        (res) => {
          clearTimeout(timer);
          const headers: Record<string, string | string[]> = {};
          for (const [name, value] of Object.entries(res.headers)) {
            if (value !== undefined) headers[name] = value;
          }
          const result: RawResponse = {
            status: res.statusCode ?? 0,
            headers,
            remoteIp: ip,
            timingMs: Math.round(performance.now() - started),
          };
          const limit = options.maxBodyBytes;
          if (limit === undefined) {
            res.destroy();
            resolve(result);
            return;
          }

          const chunks: Buffer[] = [];
          let size = 0;
          let finished = false;
          const finish = (slow: boolean): void => {
            if (finished) return;
            finished = true;
            clearTimeout(timer);
            res.destroy();
            resolve({
              ...result,
              body: Buffer.concat(chunks).subarray(0, limit).toString('utf8'),
              truncated: slow || size > limit,
            });
          };
          timer = setTimeout(() => finish(true), options.timeoutMs);
          res.on('data', (chunk: Buffer) => {
            chunks.push(chunk);
            size += chunk.length;
            if (size > limit) finish(false);
          });
          res.on('end', () => finish(false));
          res.on('error', () => finish(true));
        },
      );

      timer = setTimeout(() => {
        req.destroy(new HttpRequestError('TIMEOUT', `no response within ${options.timeoutMs}ms`));
      }, options.timeoutMs);

      req.on('error', (err) => {
        clearTimeout(timer);
        reject(toHttpError(err));
      });

      req.end();
    } catch (err) {
      clearTimeout(timer);
      reject(
        new HttpRequestError(
          'INVALID_URL',
          err instanceof Error ? err.message : 'could not build the request',
        ),
      );
    }
  });
}
