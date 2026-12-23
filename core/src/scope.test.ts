import { describe, expect, it } from 'vitest';
import { checkScope, matchesScopePattern, normalizeScopePattern } from './scope.js';

describe('normalizeScopePattern', () => {
  it('normalizes case, whitespace and a single trailing dot', () => {
    expect(normalizeScopePattern('  EXAMPLE.COM. ')).toBe('example.com');
    expect(normalizeScopePattern('*.Example.COM.')).toBe('*.example.com');
    expect(normalizeScopePattern('203.0.113.10')).toBe('203.0.113.10');
    expect(normalizeScopePattern('2001:db8::1')).toBe('2001:db8::1');
  });

  it('rejects overly broad or malformed patterns', () => {
    for (const bad of [
      '',
      '*',
      '*.',
      '*.com',
      'foo.*.example.com',
      'https://example.com',
      'example.com/path',
      'example.com:443',
      '*.192.0.2.1',
      '-bad.example.com',
      'bad-.example.com',
      'a..example.com',
    ]) {
      expect(normalizeScopePattern(bad), bad).toBeNull();
    }
  });
});

describe('matchesScopePattern', () => {
  it('matches exact hostnames without matching subdomains or lookalikes', () => {
    expect(matchesScopePattern('example.com', 'example.com')).toBe(true);
    expect(matchesScopePattern('EXAMPLE.COM.', 'example.com')).toBe(true);
    expect(matchesScopePattern('www.example.com', 'example.com')).toBe(false);
    expect(matchesScopePattern('notexample.com', 'example.com')).toBe(false);
  });

  it('matches subdomains for wildcard patterns without matching the apex or lookalikes', () => {
    expect(matchesScopePattern('www.example.com', '*.example.com')).toBe(true);
    expect(matchesScopePattern('a.b.example.com', '*.example.com')).toBe(true);
    expect(matchesScopePattern('example.com', '*.example.com')).toBe(false);
    expect(matchesScopePattern('notexample.com', '*.example.com')).toBe(false);
  });
});

describe('checkScope', () => {
  const scope = {
    include: ['example.com', '*.example.com'],
    exclude: ['admin.example.com', '*.internal.example.com'],
  };

  it('allows exact and wildcard included hosts', () => {
    expect(checkScope('example.com', scope)).toEqual({
      allowed: true,
      reason: 'included by scope pattern "example.com"',
      matchedPattern: 'example.com',
    });
    expect(checkScope('api.example.com', scope)).toEqual({
      allowed: true,
      reason: 'included by scope pattern "*.example.com"',
      matchedPattern: '*.example.com',
    });
  });

  it('always prefers exclude over include', () => {
    expect(checkScope('admin.example.com', scope)).toMatchObject({
      allowed: false,
      matchedPattern: 'admin.example.com',
    });
    expect(checkScope('db.internal.example.com', scope)).toMatchObject({
      allowed: false,
      matchedPattern: '*.internal.example.com',
    });
  });

  it('denies hosts not matched by any include pattern', () => {
    expect(checkScope('other.example', scope)).toEqual({
      allowed: false,
      reason: 'target did not match any include pattern in scope',
      matchedPattern: null,
    });
  });
});
