import { isIP } from 'node:net';
import { registrableDomain } from '../dns/domain.js';
import { fetchHttp, type FetchOptions } from '../http/fetch.js';
import { requestOnce, type RawResponse } from '../http/request.js';
import { parseCrtSh } from './parse.js';
import type { CtError, CtResult } from './types.js';

export const CT_URL = 'https://crt.sh/';

/** Longest answer that is read. A longer one is reported as incomplete. */
const MAX_BODY_BYTES = 8 * 1024 * 1024;

/** crt.sh can be slow for big domains, so this is longer than the default. */
const TIMEOUT_MS = 30_000;
const MAX_ATTEMPTS = 2;
const RETRY_STATUS = new Set([502, 503, 504]);

export type CtFetchOptions = Omit<FetchOptions, 'send'> & {
  /** Injectable for tests. Defaults to a real HTTP request. */
  send?: typeof requestOnce;
};

function failed(domain: string, error: CtError): CtResult {
  return {
    domain,
    source: 'crt.sh',
    names: [],
    namesTruncated: false,
    certificates: 0,
    issuers: [],
    error,
  };
}

/**
 * Asks crt.sh for the hostnames seen in public Certificate Transparency logs
 * for the registrable domain of the target. The only data sent is that domain
 * name. Nothing is sent to the target. Returns null when the target is an IP
 * address or has no registrable domain. A failure is returned as an error in
 * the result and never thrown.
 */
export async function fetchCt(
  target: string,
  options: CtFetchOptions = {},
): Promise<CtResult | null> {
  if (isIP(target) !== 0) return null;
  const domain = registrableDomain(target.toLowerCase());
  if (domain === null) return null;

  const { send = requestOnce, ...fetchOptions } = options;
  const query = new URLSearchParams({ q: `%.${domain}`, output: 'json' });
  let finalHttp: Awaited<ReturnType<typeof fetchHttp>> | undefined;
  let finalSeen: { last?: RawResponse } = {};
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
    const seen: { last?: RawResponse } = {};
    const http = await fetchHttp(`${CT_URL}?${query.toString()}`, {
      ...fetchOptions,
      timeoutMs: fetchOptions.timeoutMs ?? TIMEOUT_MS,
      send: async (url, ip, sendOptions) => {
        const response = await send(url, ip, { ...sendOptions, maxBodyBytes: MAX_BODY_BYTES });
        seen.last = response;
        return response;
      },
    });
    finalHttp = http;
    finalSeen = seen;

    const status = http.hops.at(-1)?.status ?? 0;
    const retryable =
      http.error?.code === 'TIMEOUT' ||
      http.error?.code === 'CONNECTION_FAILED' ||
      RETRY_STATUS.has(status);
    if (!retryable || attempt === MAX_ATTEMPTS - 1) break;
  }

  if (finalHttp?.error !== null && finalHttp?.error !== undefined) {
    return failed(domain, { code: finalHttp.error.code, message: finalHttp.error.message });
  }

  const status = finalHttp?.hops.at(-1)?.status ?? 0;
  if (status !== 200) {
    return failed(domain, { code: 'BAD_STATUS', message: `crt.sh answered with status ${status}` });
  }

  const last = finalSeen.last;
  if (last?.truncated === true) {
    return failed(domain, {
      code: 'INCOMPLETE',
      message: 'the crt.sh answer was too large or too slow to read in full',
    });
  }

  const parsed = last?.body === undefined ? null : parseCrtSh(last.body, domain);
  if (parsed === null) {
    return failed(domain, {
      code: 'BAD_RESPONSE',
      message: 'crt.sh did not answer with a JSON list',
    });
  }

  return { domain, source: 'crt.sh', ...parsed, error: null };
}
