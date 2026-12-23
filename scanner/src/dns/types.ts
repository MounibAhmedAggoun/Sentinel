export type DnsErrorCode = 'NXDOMAIN' | 'NODATA' | 'TIMEOUT' | 'SERVFAIL' | 'REFUSED' | 'UNKNOWN';

export interface DnsError {
  code: DnsErrorCode;
  message: string;
}

/** Every lookup returns records or a structured error. It never throws. */
export type DnsLookup<T> = { ok: true; records: T[] } | { ok: false; error: DnsError };

export interface MxRecord {
  exchange: string;
  priority: number;
}

export interface CaaRecord {
  critical: boolean;
  tag: string;
  value: string;
}

export interface SpfRecord {
  raw: string;
  /** The "all" mechanism: "-all", "~all", "?all", "+all", or null if missing. */
  all: '-all' | '~all' | '?all' | '+all' | null;
}

export interface DmarcRecord {
  raw: string;
  policy: 'none' | 'quarantine' | 'reject' | null;
}

export interface MtaStsRecord {
  raw: string;
  /** The id value (1 to 32 letters or digits), or null if missing or invalid. */
  id: string | null;
}

export interface TlsRptRecord {
  raw: string;
  /** The rua targets (mailto: or https:). Empty if missing or invalid. */
  rua: string[];
}

export interface WildcardProbe {
  /** A random name under the scanned name that nobody should have published. */
  name: string;
  a: DnsLookup<string>;
  aaaa: DnsLookup<string>;
}

export interface DsRecord {
  keyTag: number;
  algorithm: number;
  digestType: number;
  digest: string;
}

export interface DnskeyRecord {
  flags: number;
  protocol: number;
  algorithm: number;
  publicKey: string;
}

export interface DnssecResult {
  ds: DsRecord[];
  dnskey: DnskeyRecord[];
  authenticated: boolean;
}

export interface DnsResult {
  hostname: string;
  a: DnsLookup<string>;
  aaaa: DnsLookup<string>;
  mx: DnsLookup<MxRecord>;
  ns: DnsLookup<string>;
  txt: DnsLookup<string>;
  caa: DnsLookup<CaaRecord>;
  caaFoundAt: string | null;
  dmarcTxt: DnsLookup<string>;
  dmarcFoundAt: string | null;
  spf: SpfRecord | null;
  dmarc: DmarcRecord | null;
  mtaStsTxt: DnsLookup<string>;
  /** The record that starts with v=STSv1, or null if none. */
  mtaSts: MtaStsRecord | null;
  tlsRptTxt: DnsLookup<string>;
  /** The record that starts with v=TLSRPTv1, or null if none. */
  tlsRpt: TlsRptRecord | null;
  /** Lookups for a random name under the scanned name, to detect a wildcard record. */
  wildcard: WildcardProbe;
  dnssec: DnssecResult | null;
}
