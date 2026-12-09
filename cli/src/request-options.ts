export type UserAgentParse = { ok: true; value: string } | { ok: false; error: string };
export type MaxRedirectsParse = { ok: true; count: number } | { ok: false; error: string };

const MAX_USER_AGENT_LENGTH = 200;
const MAX_REDIRECTS_LIMIT = 10;

/**
 * Checks the --user-agent text. Printable ASCII only, so it cannot carry a line
 * break or any other control character into a request header.
 */
export function parseUserAgent(raw: string): UserAgentParse {
  if (raw.trim() === '') {
    return { ok: false, error: 'user agent must not be empty' };
  }
  if (raw.length > MAX_USER_AGENT_LENGTH) {
    return { ok: false, error: `user agent must be at most ${MAX_USER_AGENT_LENGTH} characters` };
  }
  if (!/^[\x20-\x7e]+$/.test(raw)) {
    return { ok: false, error: 'user agent must use printable ASCII characters only' };
  }
  return { ok: true, value: raw };
}

/** Checks --max-redirects: a whole number from 1 to 10. */
export function parseMaxRedirects(raw: string): MaxRedirectsParse {
  if (!/^\d+$/.test(raw)) {
    return {
      ok: false,
      error: `max redirects must be a whole number from 1 to ${MAX_REDIRECTS_LIMIT}`,
    };
  }
  const count = Number(raw);
  if (count < 1 || count > MAX_REDIRECTS_LIMIT) {
    return { ok: false, error: `max redirects must be from 1 to ${MAX_REDIRECTS_LIMIT}` };
  }
  return { ok: true, count };
}
