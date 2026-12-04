import type { HttpErrorCode } from '../http/types.js';

export type CtErrorCode = HttpErrorCode | 'BAD_STATUS' | 'BAD_RESPONSE' | 'INCOMPLETE';

export interface CtError {
  code: CtErrorCode;
  message: string;
}

export interface CtIssuer {
  /** The issuer name as crt.sh reports it. */
  name: string;
  /** How many distinct certificates this issuer signed for the names that were kept. */
  certificates: number;
}

/**
 * Hostnames seen in public Certificate Transparency logs for a domain, from a
 * crt.sh search. The certificates themselves are not stored, only the names.
 */
export interface CtResult {
  /** The registrable domain that was searched. */
  domain: string;
  source: 'crt.sh';
  /** Distinct hostnames at or under the domain, sorted. Wildcards keep their "*." prefix. */
  names: string[];
  /** True when more names were seen than the list holds. */
  namesTruncated: boolean;
  /** Distinct certificates, counted by issuer and serial number, that had a kept name. */
  certificates: number;
  issuers: CtIssuer[];
  error: CtError | null;
}
