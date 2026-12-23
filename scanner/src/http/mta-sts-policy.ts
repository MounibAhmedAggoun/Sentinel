import { fetchHttp, type FetchOptions } from './fetch.js';
import { requestOnce } from './request.js';
import type { MtaStsPolicyMode, MtaStsPolicyResult } from './types.js';

export const MTA_STS_POLICY_PATH = '/.well-known/mta-sts.txt';
const MAX_BODY_BYTES = 64 * 1024;

export interface ParsedMtaStsPolicy {
  mode: MtaStsPolicyMode | null;
  maxAge: number | null;
  mx: string[];
}

export function parseMtaStsPolicy(text: string): ParsedMtaStsPolicy {
  const fields = new Map<string, string[]>();
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*(version|mode|max_age|mx)\s*:\s*(.*?)\s*$/.exec(line);
    if (!match) continue;
    const key = match[1];
    const value = match[2];
    if (key !== undefined && value !== undefined) {
      fields.set(key, [...(fields.get(key) ?? []), value]);
    }
  }

  if (fields.get('version')?.[0] !== 'STSv1') {
    return { mode: null, maxAge: null, mx: [] };
  }
  const modeValue = fields.get('mode')?.[0];
  const mode: MtaStsPolicyMode | null =
    modeValue === 'testing' || modeValue === 'enforce' || modeValue === 'none' ? modeValue : null;
  const maxAgeValue = fields.get('max_age')?.[0];
  const maxAgeNumber = maxAgeValue === undefined ? Number.NaN : Number(maxAgeValue);
  const maxAge =
    /^\d{1,10}$/.test(maxAgeValue ?? '') && Number.isFinite(maxAgeNumber) ? maxAgeNumber : null;

  return { mode, maxAge, mx: fields.get('mx') ?? [] };
}

export async function fetchMtaStsPolicy(
  target: string,
  options: Omit<FetchOptions, 'send'> = {},
): Promise<MtaStsPolicyResult> {
  const url = `https://mta-sts.${target}${MTA_STS_POLICY_PATH}`;
  const seen: { last?: { body?: string } } = {};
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
  const body = seen.last?.body;
  const hop = http.hops.at(-1);
  const rawType = hop?.headers['content-type'];
  const contentType =
    typeof rawType === 'string' ? (rawType.split(';')[0]?.trim().toLowerCase() ?? null) : null;
  const observed = hop?.status === 200 && contentType === 'text/plain';
  const parsed =
    observed && body !== undefined ? parseMtaStsPolicy(body) : { mode: null, maxAge: null, mx: [] };

  return {
    url,
    finalUrl: http.finalUrl,
    status: hop?.status ?? null,
    observed,
    ...parsed,
    error: http.error,
  };
}
