import { describe, expect, it } from 'vitest';
import { RULE_CATALOG } from './catalog.js';
import { RULE_IDS } from './ids.js';
import { findRegisteredRule, RULE_REGISTRY } from './registry.js';

describe('RULE_REGISTRY', () => {
  it('contains every catalog rule exactly once', () => {
    expect(RULE_REGISTRY.map((rule) => rule.id)).toEqual(RULE_CATALOG.map((rule) => rule.id));
    expect(new Set(RULE_REGISTRY.map((rule) => rule.id)).size).toBe(RULE_REGISTRY.length);
  });

  it('contains every stable rule ID', () => {
    expect(new Set(RULE_REGISTRY.map((rule) => rule.id))).toEqual(new Set(Object.values(RULE_IDS)));
  });

  it('finds a rule and documentation by ID', () => {
    const rule = findRegisteredRule('HTTP-001');
    expect(rule?.id).toBe('HTTP-001');
    expect(rule?.documentation.why.trim()).not.toBe('');
  });

  it('returns undefined for unknown IDs', () => {
    expect(findRegisteredRule('NOT-A-RULE')).toBeUndefined();
  });
});
