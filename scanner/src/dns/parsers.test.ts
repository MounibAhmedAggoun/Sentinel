import { describe, expect, it } from 'vitest';
import { parseDmarc, parseMtaSts, parseSpf, parseTlsRpt } from './parsers.js';

describe('parseSpf', () => {
  it.each([
    ['v=spf1 include:_spf.google.com -all', '-all'],
    ['v=spf1 include:_spf.google.com ~all', '~all'],
    ['v=spf1 ?all', '?all'],
    ['v=spf1 +all', '+all'],
    ['v=spf1 all', '+all'],
    ['V=SPF1 -ALL', '-all'],
  ])('parses %j', (raw, all) => {
    expect(parseSpf(['unrelated', raw])).toEqual({ raw, all });
  });

  it('returns all: null when the record has no "all" mechanism', () => {
    expect(parseSpf(['v=spf1 include:example.com'])?.all).toBeNull();
  });

  it('returns null when there is no SPF record', () => {
    expect(parseSpf(['google-site-verification=abc', 'hello'])).toBeNull();
    expect(parseSpf([])).toBeNull();
  });

  it('does not match records that merely mention spf1', () => {
    expect(parseSpf(['not v=spf1 -all'])).toBeNull();
  });
});

describe('parseDmarc', () => {
  it.each([
    ['v=DMARC1; p=none; rua=mailto:a@example.com', 'none'],
    ['v=DMARC1; p=quarantine', 'quarantine'],
    ['v=DMARC1; p=reject; pct=100', 'reject'],
    ['v=DMARC1;p=REJECT;', 'reject'],
  ])('parses %j', (raw, policy) => {
    expect(parseDmarc([raw])).toEqual({ raw, policy });
  });

  it('returns policy: null when p= is missing or invalid', () => {
    expect(parseDmarc(['v=DMARC1; rua=mailto:a@example.com'])?.policy).toBeNull();
    expect(parseDmarc(['v=DMARC1; p=bogus'])?.policy).toBeNull();
  });

  it('does not mistake sp= for p=', () => {
    expect(parseDmarc(['v=DMARC1; sp=reject'])?.policy).toBeNull();
  });

  it('returns null when there is no DMARC record', () => {
    expect(parseDmarc(['v=spf1 -all'])).toBeNull();
    expect(parseDmarc([])).toBeNull();
  });
});

describe('parseMtaSts', () => {
  it.each([
    ['v=STSv1; id=20261202000000Z', '20261202000000Z'],
    ['v=STSv1;id=abc123;', 'abc123'],
    ['v=STSv1; id=a', 'a'],
    ['v=STSv1; id=' + 'a'.repeat(32), 'a'.repeat(32)],
  ])('parses %j', (raw, id) => {
    expect(parseMtaSts(['unrelated', raw])).toEqual({ raw, id });
  });

  it('returns id: null when id is missing or invalid', () => {
    expect(parseMtaSts(['v=STSv1'])?.id).toBeNull();
    expect(parseMtaSts(['v=STSv1; id='])?.id).toBeNull();
    expect(parseMtaSts(['v=STSv1; id=ab-c'])?.id).toBeNull();
    expect(parseMtaSts(['v=STSv1; id=' + 'a'.repeat(33)])?.id).toBeNull();
  });

  it('returns null when there is no MTA-STS record', () => {
    expect(parseMtaSts(['v=spf1 -all', 'hello'])).toBeNull();
    expect(parseMtaSts([])).toBeNull();
  });

  it('does not match records that merely mention STSv1', () => {
    expect(parseMtaSts(['not v=STSv1; id=abc'])).toBeNull();
  });

  it('requires the RFC case-sensitive STSv1 version tag', () => {
    expect(parseMtaSts(['v=stsv1; id=abc'])).toBeNull();
    expect(parseMtaSts(['V=STSv1; id=abc'])).toBeNull();
  });
});

describe('parseTlsRpt', () => {
  it.each([
    ['v=TLSRPTv1; rua=mailto:a@example.com', ['mailto:a@example.com']],
    ['v=TLSRPTv1;rua=https://reports.example.com/tlsrpt', ['https://reports.example.com/tlsrpt']],
    [
      'v=TLSRPTv1; rua=mailto:a@example.com, https://reports.example.com/tlsrpt',
      ['mailto:a@example.com', 'https://reports.example.com/tlsrpt'],
    ],
  ])('parses %j', (raw, rua) => {
    expect(parseTlsRpt(['unrelated', raw])).toEqual({ raw, rua });
  });

  it('keeps only mailto: and https: addresses', () => {
    expect(
      parseTlsRpt(['v=TLSRPTv1; rua=ftp://x.example.com,mailto:a@example.com,a@example.com'])?.rua,
    ).toEqual(['mailto:a@example.com']);
  });

  it('returns an empty rua when it is missing or has no valid address', () => {
    expect(parseTlsRpt(['v=TLSRPTv1'])?.rua).toEqual([]);
    expect(parseTlsRpt(['v=TLSRPTv1; rua='])?.rua).toEqual([]);
    expect(parseTlsRpt(['v=TLSRPTv1; rua=http://x.example.com'])?.rua).toEqual([]);
  });

  it('returns null when there is no TLS-RPT record', () => {
    expect(parseTlsRpt(['v=spf1 -all', 'hello'])).toBeNull();
    expect(parseTlsRpt([])).toBeNull();
  });

  it('does not match records that merely mention TLSRPTv1', () => {
    expect(parseTlsRpt(['not v=TLSRPTv1; rua=mailto:a@example.com'])).toBeNull();
  });

  it('requires the RFC case-sensitive TLSRPTv1 version tag', () => {
    expect(parseTlsRpt(['v=tlsrptv1; rua=mailto:a@example.com'])).toBeNull();
    expect(parseTlsRpt(['V=TLSRPTv1; rua=mailto:a@example.com'])).toBeNull();
  });
});
