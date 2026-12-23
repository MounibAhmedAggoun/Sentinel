import { isIP } from 'node:net';

export interface ScopeRules {
  include: readonly string[];
  exclude: readonly string[];
}

export interface ScopeMatch {
  allowed: boolean;
  reason: string;
  matchedPattern: string | null;
}

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function stripTrailingDot(value: string): string {
  return value.endsWith('.') ? value.slice(0, -1) : value;
}

/**
 * Normalizes a scope pattern (exact hostname, IP address, or leading `*.` wildcard).
 * Returns null if the pattern is malformed or overly broad (for example `*` or `*.com`).
 */
export function normalizeScopePattern(raw: string): string | null {
  const cleaned = stripTrailingDot(raw.trim().toLowerCase());
  if (cleaned === '' || cleaned.length > 253) return null;

  if (cleaned.startsWith('*.')) {
    const suffix = cleaned.slice(2);
    if (suffix === '' || suffix.includes('*') || isIP(suffix) !== 0) return null;
    const labels = suffix.split('.');
    // Require at least two labels after `*.` so a pattern cannot cover an entire TLD.
    if (labels.length < 2) return null;
    if (!labels.every((label) => HOST_LABEL.test(label))) return null;
    return `*.${suffix}`;
  }

  if (cleaned.includes('*')) return null;
  if (isIP(cleaned) !== 0) return cleaned;

  const labels = cleaned.split('.');
  if (!labels.every((label) => HOST_LABEL.test(label))) return null;
  return cleaned;
}

/** True when a normalized hostname or IP matches a single normalized scope pattern. */
export function matchesScopePattern(target: string, pattern: string): boolean {
  const normalizedTarget = stripTrailingDot(target.trim().toLowerCase());
  const normalizedPattern = normalizeScopePattern(pattern);
  if (normalizedTarget === '' || normalizedPattern === null) return false;

  if (normalizedPattern.startsWith('*.')) {
    const suffix = normalizedPattern.slice(2);
    return normalizedTarget.endsWith(`.${suffix}`) && normalizedTarget.length > suffix.length + 1;
  }

  return normalizedTarget === normalizedPattern;
}

/**
 * Checks whether a hostname or IP is permitted by the given scope rules.
 * `exclude` always wins over `include`. Pure: performs no DNS or network activity.
 */
export function checkScope(target: string, scope: ScopeRules): ScopeMatch {
  const normalized = stripTrailingDot(target.trim().toLowerCase());
  if (normalized === '') {
    return { allowed: false, reason: 'target is empty', matchedPattern: null };
  }

  for (const pattern of scope.exclude) {
    if (matchesScopePattern(normalized, pattern)) {
      return {
        allowed: false,
        reason: `excluded by scope pattern "${pattern}"`,
        matchedPattern: pattern,
      };
    }
  }

  for (const pattern of scope.include) {
    if (matchesScopePattern(normalized, pattern)) {
      return {
        allowed: true,
        reason: `included by scope pattern "${pattern}"`,
        matchedPattern: pattern,
      };
    }
  }

  return {
    allowed: false,
    reason: 'target did not match any include pattern in scope',
    matchedPattern: null,
  };
}
