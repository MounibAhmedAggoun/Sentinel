import { readFile, stat } from 'node:fs/promises';
import { z } from 'zod';
import { normalizeScopePattern, type ScopeRules } from '@sentinel/core';

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_PATTERNS = 500;
const MAX_ISSUES_SHOWN = 5;

const patternSchema = z.string().transform((value, ctx) => {
  const normalized = normalizeScopePattern(value);
  if (normalized === null) {
    ctx.addIssue({
      code: 'custom',
      message: 'must be a valid hostname, IP address, or *.example.com wildcard',
    });
    return z.NEVER;
  }
  return normalized;
});

const scopeFileSchema = z.strictObject({
  include: z
    .array(patternSchema)
    .min(1, 'at least one include pattern is required')
    .max(MAX_PATTERNS),
  exclude: z.array(patternSchema).max(MAX_PATTERNS).optional().default([]),
});

export type ScopeOutcome = { ok: true; scope: ScopeRules } | { ok: false; error: string };

/**
 * Reads a scope file: {"include": ["example.com", "*.example.com"], "exclude"?: [...]}.
 * Unknown keys, empty include lists and malformed/broad patterns (like `*` or `*.com`)
 * are rejected so a typo cannot accidentally widen the allowed targets. Never throws.
 */
export async function loadScope(filePath: string): Promise<ScopeOutcome> {
  let text: string;
  try {
    const info = await stat(filePath);
    if (!info.isFile()) return { ok: false, error: 'not a regular file' };
    if (info.size > MAX_FILE_BYTES) return { ok: false, error: 'file is larger than 1 MB' };
    text = await readFile(filePath, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return { ok: false, error: code === 'ENOENT' ? 'file not found' : 'could not read file' };
  }

  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return { ok: false, error: 'file is not valid JSON' };
  }

  const parsed = scopeFileSchema.safeParse(data);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .slice(0, MAX_ISSUES_SHOWN)
      .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`);
    const more = parsed.error.issues.length - issues.length;
    const suffix = more > 0 ? `; and ${more} more` : '';
    return { ok: false, error: `not a valid scope file: ${issues.join('; ')}${suffix}` };
  }

  return { ok: true, scope: parsed.data };
}
