import { describe, expect, it } from 'vitest';
import { parseSecurityTxt } from './security-txt.js';

const NOW = new Date('2026-11-28T00:00:00.000Z');

// The signed example from RFC 9116 section 2.7.
const SIGNED = `-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

# Canonical URI
Canonical: https://example.com/.well-known/security.txt

# Our security address
Contact: mailto:security@example.com

Expires: 2027-12-31T18:37:07z
-----BEGIN PGP SIGNATURE-----
Version: GnuPG v2.2

Contact: mailto:inside-the-signature@example.com
-----END PGP SIGNATURE-----
`;

describe('parseSecurityTxt', () => {
  it('reads a minimal valid file', () => {
    const parsed = parseSecurityTxt(
      'Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n',
      NOW,
    );

    expect(parsed).toEqual({
      signed: false,
      hasContact: true,
      expiresCount: 1,
      expires: '2027-01-01T00:00:00.000Z',
      expired: false,
    });
  });

  it('handles CRLF line endings, comments, blank lines and any case in field names', () => {
    const text =
      '# a comment\r\n\r\nCONTACT: https://example.com/security\r\n# Contact: ignored\r\nexpires: 2027-01-01T00:00:00Z\r\n';

    expect(parseSecurityTxt(text, NOW)).toMatchObject({ hasContact: true, expiresCount: 1 });
  });

  it('reads the lowercase z that the RFC uses in its own example', () => {
    const parsed = parseSecurityTxt('Contact: a@b\nExpires: 2021-12-31T18:37:07z\n', NOW);

    expect(parsed.expires).toBe('2021-12-31T18:37:07.000Z');
    expect(parsed.expired).toBe(true);
  });

  it('reports a file with no Contact field', () => {
    const parsed = parseSecurityTxt('Expires: 2027-01-01T00:00:00Z\n', NOW);

    expect(parsed.hasContact).toBe(false);
  });

  it('does not count a field name that only starts with Contact, or a Contact with no value', () => {
    expect(parseSecurityTxt('Contact-Other: x\nContact:\nContact:   \n', NOW).hasContact).toBe(
      false,
    );
  });

  it('reports a file with no Expires field', () => {
    const parsed = parseSecurityTxt('Contact: mailto:a@example.com\n', NOW);

    expect(parsed).toMatchObject({ expiresCount: 0, expires: null, expired: false });
  });

  it('counts more than one Expires field and uses the first', () => {
    const parsed = parseSecurityTxt(
      'Contact: a@b\nExpires: 2027-01-01T00:00:00Z\nExpires: 2028-01-01T00:00:00Z\n',
      NOW,
    );

    expect(parsed.expiresCount).toBe(2);
    expect(parsed.expires).toBe('2027-01-01T00:00:00.000Z');
  });

  it('marks an Expires date in the past as expired, and one in the future as not', () => {
    const past = parseSecurityTxt('Contact: a@b\nExpires: 2026-11-27T00:00:00Z\n', NOW);
    const future = parseSecurityTxt('Contact: a@b\nExpires: 2026-11-29T00:00:00Z\n', NOW);

    expect(past.expired).toBe(true);
    expect(future.expired).toBe(false);
  });

  it('keeps an Expires value that is not a date, without calling it expired', () => {
    const parsed = parseSecurityTxt('Contact: a@b\nExpires: next tuesday\n', NOW);

    expect(parsed).toMatchObject({ expiresCount: 1, expires: null, expired: false });
  });

  it('reads a signed file and ignores everything inside the signature block', () => {
    const parsed = parseSecurityTxt(SIGNED, NOW);

    expect(parsed).toMatchObject({
      signed: true,
      hasContact: true,
      expiresCount: 1,
      expires: '2027-12-31T18:37:07.000Z',
      expired: false,
    });
  });

  it('does not take a Contact line that sits only inside the signature block', () => {
    const text = SIGNED.replace('Contact: mailto:security@example.com\n', '');

    expect(parseSecurityTxt(text, NOW).hasContact).toBe(false);
  });

  it('reads an empty file as having nothing', () => {
    expect(parseSecurityTxt('', NOW)).toEqual({
      signed: false,
      hasContact: false,
      expiresCount: 0,
      expires: null,
      expired: false,
    });
  });
});
