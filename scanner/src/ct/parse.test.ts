import { describe, expect, it } from 'vitest';
import { parseCrtSh } from './parse.js';

const A = 'C=US, O=Issuer A, CN=Issuer A CA';
const B = 'C=GB, O=Issuer B, CN=Issuer B CA';

const ROWS = [
  { id: 1, issuer_name: A, serial_number: '01', name_value: '*.example.com\nexample.com' },
  { id: 2, issuer_name: A, serial_number: '01', name_value: '*.example.com\nexample.com' },
  {
    id: 3,
    issuer_name: B,
    serial_number: '02',
    name_value: 'dev.example.com\nexample.com\nuser@example.com\nm.testexample.com',
  },
  { id: 4, issuer_name: A, serial_number: '03', name_value: 'www.example.com' },
  { id: 5, issuer_name: A, serial_number: '04', name_value: 'subjectname@example.com' },
];

describe('parseCrtSh', () => {
  it('keeps the hostnames at or under the domain, sorted and without repeats', () => {
    const parsed = parseCrtSh(JSON.stringify(ROWS), 'example.com');

    expect(parsed?.names).toEqual([
      '*.example.com',
      'dev.example.com',
      'example.com',
      'www.example.com',
    ]);
    expect(parsed?.namesTruncated).toBe(false);
  });

  it('drops email addresses, free text and names of other domains', () => {
    const body = JSON.stringify([
      {
        id: 1,
        issuer_name: A,
        serial_number: '01',
        name_value:
          'AS207960 Test Intermediate - example.com\nuser@example.com\nm.testexample.com\nexample.org\nok.example.com',
      },
    ]);

    expect(parseCrtSh(body, 'example.com')?.names).toEqual(['ok.example.com']);
  });

  it('drops names with control characters, spaces or a bad shape', () => {
    const body = JSON.stringify([
      {
        id: 1,
        issuer_name: A,
        serial_number: '01',
        name_value:
          'a\u001b[31mb.example.com\nwith space.example.com\n-bad.example.com\nexample..com\n.example.com\nok.example.com',
      },
    ]);

    expect(parseCrtSh(body, 'example.com')?.names).toEqual(['ok.example.com']);
  });

  it('lowercases names and the domain it compares with', () => {
    const body = JSON.stringify([
      { id: 1, issuer_name: A, serial_number: '01', name_value: 'WWW.Example.COM' },
    ]);

    expect(parseCrtSh(body, 'Example.com')?.names).toEqual(['www.example.com']);
  });

  it('counts a certificate once even when it appears in several rows', () => {
    const parsed = parseCrtSh(JSON.stringify(ROWS), 'example.com');

    // Rows 1 and 2 are the same certificate. Row 5 has no usable name.
    expect(parsed?.certificates).toBe(3);
  });

  it('counts certificates per issuer, most first', () => {
    const parsed = parseCrtSh(JSON.stringify(ROWS), 'example.com');

    expect(parsed?.issuers).toEqual([
      { name: A, certificates: 2 },
      { name: B, certificates: 1 },
    ]);
  });

  it('cuts the list at the limit and says so', () => {
    const parsed = parseCrtSh(JSON.stringify(ROWS), 'example.com', 2);

    expect(parsed?.names).toEqual(['*.example.com', 'dev.example.com']);
    expect(parsed?.namesTruncated).toBe(true);
  });

  it('cuts a very long issuer name', () => {
    const body = JSON.stringify([
      { id: 1, issuer_name: 'x'.repeat(500), serial_number: '01', name_value: 'example.com' },
    ]);

    expect(parseCrtSh(body, 'example.com')?.issuers[0]?.name).toHaveLength(200);
  });

  it('skips rows that are not objects or have no name_value', () => {
    const body = JSON.stringify([
      null,
      'text',
      42,
      { id: 1, issuer_name: A, serial_number: '01' },
      { id: 2, issuer_name: A, serial_number: '02', name_value: 7 },
      { id: 3, issuer_name: A, serial_number: '03', name_value: 'example.com' },
    ]);

    const parsed = parseCrtSh(body, 'example.com');

    expect(parsed?.names).toEqual(['example.com']);
    expect(parsed?.certificates).toBe(1);
  });

  it('returns an empty list for an empty JSON array', () => {
    expect(parseCrtSh('[]', 'example.com')).toEqual({
      names: [],
      namesTruncated: false,
      certificates: 0,
      issuers: [],
    });
  });

  it('returns null when the body is not JSON or not a list', () => {
    expect(parseCrtSh('<html>502 Bad Gateway</html>', 'example.com')).toBeNull();
    expect(parseCrtSh('{"error":"x"}', 'example.com')).toBeNull();
    expect(parseCrtSh('', 'example.com')).toBeNull();
  });
});
