export type HttpErrorCode =
  | 'INVALID_URL'
  | 'BLOCKED_TARGET'
  | 'TIMEOUT'
  | 'TOO_MANY_REDIRECTS'
  | 'CONNECTION_FAILED'
  | 'TLS_ERROR'
  | 'UNKNOWN';

export interface HttpError {
  code: HttpErrorCode;
  message: string;
}

export interface CookieInfo {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'strict' | 'lax' | 'none' | null;
  /** True when the cookie sets Path=/ explicitly. The Path text itself is not stored. */
  pathIsRoot: boolean;
  /** True when the cookie sets a Domain attribute. The Domain text itself is not stored. */
  hasDomain: boolean;
}

/** One request/response in a redirect chain. */
export interface HttpHop {
  url: string;
  status: number;
  /** Header names are lowercased. */
  headers: Record<string, string | string[]>;
  cookies: CookieInfo[];
  /** The validated IP we actually connected to. */
  remoteIp: string;
  timingMs: number;
}

/** Hops are kept even when an error happens part-way through the chain. */
export interface HttpResult {
  startUrl: string;
  finalUrl: string | null;
  hops: HttpHop[];
  error: HttpError | null;
}

/**
 * What Sentinel saw at /.well-known/security.txt (RFC 9116). The text of the
 * file is never stored, because its Contact lines can hold a person's email
 * address or phone number.
 */
export interface SecurityTxtResult {
  /** The URL that was requested first. */
  url: string;
  /** The URL of the last response, after any redirects. Null when no response came. */
  finalUrl: string | null;
  /** HTTP status of the last response. Null when no response came. */
  status: number | null;
  /** The Content-Type header of the last response, without parameters. Null when absent. */
  contentType: string | null;
  /** True when the response was 200 with a text/plain content type, so a file was served. */
  observed: boolean;
  /** True when the file has at least one Contact field. */
  hasContact: boolean;
  /** How many Expires fields the file has. */
  expiresCount: number;
  /** The first Expires value as an ISO 8601 timestamp. Null when absent or unreadable. */
  expires: string | null;
  /** True when that Expires date was already in the past when the scan ran. */
  expired: boolean;
  /** True when the file is wrapped in an OpenPGP cleartext signature. The signature is not checked. */
  signed: boolean;
  /** True when the file was longer than the size limit and only the start was read. */
  truncated: boolean;
  error: HttpError | null;
}

/**
 * The other name of an apex and www pair: "www." added to the scanned name, or
 * removed from it. Null for IP addresses and for names that are neither.
 */
export interface CounterpartResult {
  /** The other name that was checked. */
  hostname: string;
  /** False when that name did not resolve in DNS, so no request was made. */
  resolves: boolean;
  /** CNAME targets when the counterpart has a dangling CNAME; otherwise empty. */
  danglingCnameTargets: string[];
  /** The HTTPS result for that name. Null when it did not resolve. */
  http: HttpResult | null;
}

export type MtaStsPolicyMode = 'testing' | 'enforce' | 'none';

export interface MtaStsPolicyResult {
  url: string;
  finalUrl: string | null;
  status: number | null;
  observed: boolean;
  mode: MtaStsPolicyMode | null;
  maxAge: number | null;
  mx: string[];
  error: HttpError | null;
}
