import type { DmarcRecord, MtaStsRecord, SpfRecord, TlsRptRecord } from './types.js';

/** Finds the SPF record among TXT values and extracts its "all" mechanism. */
export function parseSpf(txtRecords: string[]): SpfRecord | null {
  const raw = txtRecords.find((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (raw === undefined) return null;

  const match = /(?:^|\s)([+\-~?]?)all(?:\s|$)/i.exec(raw);
  if (!match) return { raw, all: null };

  const qualifier = match[1] === '' ? '+' : match[1];
  return { raw, all: `${qualifier}all` as SpfRecord['all'] };
}

/** Finds the DMARC record among TXT values and extracts its policy (p=). */
export function parseDmarc(txtRecords: string[]): DmarcRecord | null {
  const raw = txtRecords.find((r) => /^v=DMARC1\s*(;|$)/i.test(r.trim()));
  if (raw === undefined) return null;

  const match = /(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\s*(?:;|$)/i.exec(raw);
  const policy = match?.[1]?.toLowerCase() as DmarcRecord['policy'] | undefined;
  return { raw, policy: policy ?? null };
}

/** Finds the MTA-STS record (v=STSv1) among TXT values and extracts its id. */
export function parseMtaSts(txtRecords: string[]): MtaStsRecord | null {
  const raw = txtRecords.find((r) => /^v=STSv1\s*(;|$)/i.test(r.trim()));
  if (raw === undefined) return null;

  const match = /(?:^|;)\s*id\s*=\s*([A-Za-z0-9]{1,32})\s*(?:;|$)/.exec(raw);
  return { raw, id: match?.[1] ?? null };
}

/** Finds the TLS-RPT record (v=TLSRPTv1) among TXT values and extracts its rua targets. */
export function parseTlsRpt(txtRecords: string[]): TlsRptRecord | null {
  const raw = txtRecords.find((r) => /^v=TLSRPTv1\s*(;|$)/i.test(r.trim()));
  if (raw === undefined) return null;

  const match = /(?:^|;)\s*rua\s*=\s*([^;]*)/i.exec(raw);
  const rua = (match?.[1] ?? '')
    .split(',')
    .map((u) => u.trim())
    .filter((u) => /^(mailto:|https:)\S+$/i.test(u));
  return { raw, rua };
}
