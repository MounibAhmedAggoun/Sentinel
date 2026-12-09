import { describe, expect, it } from 'vitest';
import { parseMaxRedirects, parseUserAgent } from './request-options.js';

describe('parseUserAgent', () => {
  it('accepts normal text', () => {
    expect(parseUserAgent('Mozilla/5.0 (X11; Linux x86_64) Sentinel-test')).toEqual({
      ok: true,
      value: 'Mozilla/5.0 (X11; Linux x86_64) Sentinel-test',
    });
  });

  it('accepts exactly 200 characters and rejects 201', () => {
    expect(parseUserAgent('a'.repeat(200)).ok).toBe(true);
    expect(parseUserAgent('a'.repeat(201))).toEqual({
      ok: false,
      error: 'user agent must be at most 200 characters',
    });
  });

  it('rejects an empty or blank value', () => {
    for (const raw of ['', '   ']) {
      expect(parseUserAgent(raw)).toEqual({ ok: false, error: 'user agent must not be empty' });
    }
  });

  it('rejects line breaks, tabs and other control characters', () => {
    for (const raw of ['a\r\nX-Injected: 1', 'a\nb', 'a\rb', 'a\tb', 'a\u0000b', 'a\u007fb']) {
      expect(parseUserAgent(raw)).toEqual({
        ok: false,
        error: 'user agent must use printable ASCII characters only',
      });
    }
  });

  it('rejects characters outside ASCII', () => {
    expect(parseUserAgent('Sentinel é').ok).toBe(false);
    expect(parseUserAgent('Sentinel 日本').ok).toBe(false);
  });
});

describe('parseMaxRedirects', () => {
  it('accepts whole numbers from 1 to 10', () => {
    expect(parseMaxRedirects('1')).toEqual({ ok: true, count: 1 });
    expect(parseMaxRedirects('5')).toEqual({ ok: true, count: 5 });
    expect(parseMaxRedirects('10')).toEqual({ ok: true, count: 10 });
  });

  it('rejects 0 and numbers above 10', () => {
    expect(parseMaxRedirects('0').ok).toBe(false);
    expect(parseMaxRedirects('11').ok).toBe(false);
    expect(parseMaxRedirects('1000').ok).toBe(false);
  });

  it('rejects anything that is not a plain whole number', () => {
    for (const raw of ['', '-1', '+3', '1.5', '1e1', 'abc', ' 5', '5 ', '0x5']) {
      expect(parseMaxRedirects(raw).ok).toBe(false);
    }
  });
});
