import type { Severity } from '@sentinel/core';
import type { CtResult } from '../ct/types.js';
import type { DnsResult } from '../dns/types.js';
import type {
  CounterpartResult,
  HttpResult,
  MtaStsPolicyResult,
  SecurityTxtResult,
} from '../http/types.js';
import type { TcpScanOutcome } from '../tcp/scan.js';
import type { TlsOutcome } from '../tls/types.js';

/** Everything the scanner collected for one target. Rules read this and nothing else. */
export interface ScanResult {
  target: string;
  dns: DnsResult;
  http: HttpResult;
  httpPlain: HttpResult;
  securityTxt: SecurityTxtResult;
  /** MTA-STS policy file. Null for IP targets or when no usable MTA-STS TXT record is observed. */
  mtaStsPolicy: MtaStsPolicyResult | null;
  /** The other name of an apex and www pair. Null when the target has none. */
  counterpart: CounterpartResult | null;
  /** Hostnames seen in public Certificate Transparency logs. Null unless --ct was used. */
  ct: CtResult | null;
  tcp: TcpScanOutcome;
  tls: TlsOutcome;
}

export interface Finding {
  /** Stable ID such as "HTTP-001". */
  ruleId: string;
  title: string;
  severity: Severity;
  /** What was observed and why it may matter. Never claims exploitability. */
  description: string;
  /** The raw observation that supports the finding. */
  evidence: Record<string, unknown>;
  /** What the authorized owner can investigate or change. */
  remediation: string;
}

/** A rule is a pure function: same scan result in, same findings out. */
export type Rule = (scan: ScanResult) => Finding[];
