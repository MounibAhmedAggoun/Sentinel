import { RULE_CATALOG, type CatalogEntry } from './catalog.js';
import { RULE_DOC_CONTENT } from './rule-docs-content.js';
import type { RuleDocContent } from './rule-docs.js';

export interface RegisteredRule extends CatalogEntry {
  documentation: RuleDocContent;
}

export const RULE_REGISTRY: readonly RegisteredRule[] = RULE_CATALOG.map((entry) => {
  const documentation = RULE_DOC_CONTENT[entry.id];
  if (documentation === undefined) {
    throw new Error(`missing rule documentation for ${entry.id}`);
  }
  return { ...entry, documentation };
});

export function findRegisteredRule(id: string): RegisteredRule | undefined {
  return RULE_REGISTRY.find((entry) => entry.id === id);
}
