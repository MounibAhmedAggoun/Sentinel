import { fetchHttp, type FetchOptions } from './fetch.js';
import { requestOnce, type RawResponse } from './request.js';
import type { SecurityTxtResult } from './types.js';

export const SECURITY_TXT_PATH = '/.well-known/security.txt';

/** Longest part of the file that is read. */
const MAX_BODY_BYTES = 65_536;

export interface ParsedSecurityTxt {
  signed: boolean;
  hasContact: boolean;
  expiresCount: number;
  expires: string | null;
  expired: boolean;
}

/** Reads the fields Sentinel cares about. The text itself is not kept. */
export function parseSecurityTxt(text: string, now: Date = new Date()): ParsedSecurityTxt {
  const lines = text.split(/\r?\n/);
  const signed = lines[0]?.trim() === '-----BEGIN PGP SIGNED MESSAGE-----';

  // A signed file starts with armor headers (for example "Hash: SHA256") and a blank line.
  let start = 0;
  if (signed) {
    const blank = lines.findIndex((line, index) => index > 0 && line.trim() === '');
    start = blank === -1 ? lines.length : blank + 1;
  }

  let hasContact = false;
  const expiresValues: string[] = [];
  for (const line of lines.slice(start)) {
    if (line.startsWith('-----BEGIN PGP SIGNATURE-----')) break;
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const colon = trimmed.indexOf(':');
    if (colon <= 0) continue;
    const name = trimmed.slice(0, colon).trim().toLowerCase();
    const value = trimmed.slice(colon + 1).trim();
    if (value === '') continue;
    if (name === 'contact') hasContact = true;
    if (name === 'expires') expiresValues.push(value);
  }

  const first = expiresValues[0];
  const time = first === undefined ? Number.NaN : Date.parse(first);
  return {
    signed,
    hasContact,
    expiresCount: expiresValues.length,
    expires: Number.isNaN(time) ? null : new Date(time).toISOString(),
    expired: !Number.isNaN(time) && time < now.getTime(),
  };
}

/**
 * Fetches /.well-known/security.txt over HTTPS, following redirects with the
 * same net-guard checks as every other request. It is the only place that
 * reads a response body, and it reads at most MAX_BODY_BYTES.
 */
export async function fetchSecurityTxt(
  target: string,
  options: Omit<FetchOptions, 'send'> = {},
): Promise<SecurityTxtResult> {
  const url = `https://${target}${SECURITY_TXT_PATH}`;
  const seen: { last?: RawResponse } = {};

  const http = await fetchHttp(url, {
    ...options,
    send: async (requestUrl, ip, sendOptions) => {
      const response = await requestOnce(requestUrl, ip, {
        ...sendOptions,
        maxBodyBytes: MAX_BODY_BYTES,
      });
      seen.last = response;
      return response;
    },
  });

  const hop = http.hops.at(-1);
  const rawType = hop?.headers['content-type'];
  const contentType =
    typeof rawType === 'string' ? (rawType.split(';')[0]?.trim().toLowerCase() ?? null) : null;
  const observed = hop?.status === 200 && contentType === 'text/plain';

  const body = observed ? seen.last?.body : undefined;
  const parsed =
    body === undefined
      ? { signed: false, hasContact: false, expiresCount: 0, expires: null, expired: false }
      : parseSecurityTxt(body);

  return {
    url,
    finalUrl: http.finalUrl,
    status: hop?.status ?? null,
    contentType,
    observed,
    ...parsed,
    truncated: observed && seen.last?.truncated === true,
    error: http.error,
  };
}
