import { describe, expect, it } from 'vitest';
import { parseMtaStsPolicy } from './mta-sts-policy.js';

describe('parseMtaStsPolicy', () => {
  it('parses a valid policy', () => {
    expect(
      parseMtaStsPolicy(
        'version: STSv1\nmode: enforce\nmx: mail.example.com\nmx: *.example.net\nmax_age: 604800\n',
      ),
    ).toEqual({
      mode: 'enforce',
      maxAge: 604800,
      mx: ['mail.example.com', '*.example.net'],
    });
  });

  it('requires the exact STSv1 version', () => {
    expect(parseMtaStsPolicy('version: stsv1\nmode: enforce\nmax_age: 604800\n')).toEqual({
      mode: null,
      maxAge: null,
      mx: [],
    });
  });

  it('rejects unknown modes and invalid max_age values', () => {
    expect(parseMtaStsPolicy('version: STSv1\nmode: forced\nmax_age: forever\n')).toEqual({
      mode: null,
      maxAge: null,
      mx: [],
    });
  });
});
