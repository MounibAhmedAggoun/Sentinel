import { readFile, stat } from 'node:fs/promises';
import { z } from 'zod';

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_ENTRIES = 500;
const MAX_ISSUES_SHOWN = 5;
const DAY_MS = 24 * 60 * 60 * 1000;

/** A date written as YYYY-MM-DD that exists on the calendar. */
function isCalendarDate(text: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(text)) return false;
  const time = Date.parse(`${text}T00:00:00Z`);
  return !Number.isNaN(time) && new Date(time).toISOString().slice(0, 10) === text;
}

const entrySchema = z.strictObject({
  rule: z.string().min(1),
  reason: z.string().trim().min(1, 'a reason is required'),
  /** When set, only the finding with exactly this title is suppressed, for example one port. */
  title: z.string().min(1).optional(),
  /** Last day, in UTC, on which the suppression applies. */
  expires: z
    .string()
    .refine(isCalendarDate, { message: 'must be a date like 2027-01-31' })
    .optional(),
  targets: z.array(z.string().min(1)).optional(),
});

const fileSchema = z.strictObject({
  suppressions: z.array(entrySchema).max(MAX_ENTRIES),
});

export type Suppression = z.infer<typeof entrySchema>;

export type SuppressionsOutcome =
  { ok: true; entries: Suppression[] } | { ok: false; error: string };

/**
 * Reads a suppressions file: {"suppressions": [{"rule", "reason", "title"?, "expires"?}]}.
 * Unknown keys, unknown rule IDs, a missing reason and a bad date are all errors,
 * so a typo cannot silently hide a finding. Never throws.
 */
export async function loadSuppressions(
  filePath: string,
  knownRules: readonly string[],
): Promise<SuppressionsOutcome> {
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

  const parsed = fileSchema.safeParse(data);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .slice(0, MAX_ISSUES_SHOWN)
      .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`);
    const more = parsed.error.issues.length - issues.length;
    const suffix = more > 0 ? `; and ${more} more` : '';
    return { ok: false, error: `not a valid suppressions file: ${issues.join('; ')}${suffix}` };
  }

  const unknown = [
    ...new Set(parsed.data.suppressions.map((e) => e.rule).filter((r) => !knownRules.includes(r))),
  ];
  if (unknown.length > 0) {
    return { ok: false, error: `unknown rule(s): ${unknown.join(', ')}` };
  }

  return { ok: true, entries: parsed.data.suppressions };
}

/** True once the whole `expires` day (UTC) has passed. */
export function isExpired(entry: Suppression, now: Date): boolean {
  if (entry.expires === undefined) return false;
  return now.getTime() >= Date.parse(`${entry.expires}T00:00:00Z`) + DAY_MS;
}

export interface AppliedSuppression {
  rule: string;
  reason: string;
  title: string | null;
  expires: string | null;
  matchedCount: number;
}

export interface SuppressionResult<T> {
  /** The findings that no active suppression covers. */
  kept: T[];
  /** How many findings were left out. */
  suppressed: number;
  /** Active entries that matched at least one finding, with match counts and reasons. */
  applied: AppliedSuppression[];
  /** Entries whose expiry day has passed. They no longer hide anything. */
  expired: Suppression[];
  /** Active entries that matched no finding in this scan. */
  unused: Suppression[];
}

/** Leaves out the findings that an active suppression covers. Pure. */
export function applySuppressions<T extends { ruleId: string; title: string }>(
  findings: readonly T[],
  entries: readonly Suppression[],
  now: Date = new Date(),
  target?: string,
): SuppressionResult<T> {
  const active = entries.filter(
    (entry) =>
      !isExpired(entry, now) &&
      (entry.targets === undefined ||
        target === undefined ||
        entry.targets.some((candidate) => candidate.toLowerCase() === target.toLowerCase())),
  );
  const expired = entries.filter((entry) => isExpired(entry, now));
  const counts = new Map<Suppression, number>();

  const kept = findings.filter((finding) => {
    const matches = active.filter(
      (entry) =>
        entry.rule === finding.ruleId &&
        (entry.title === undefined || entry.title === finding.title),
    );
    for (const entry of matches) counts.set(entry, (counts.get(entry) ?? 0) + 1);
    return matches.length === 0;
  });

  const applied: AppliedSuppression[] = [];
  for (const entry of active) {
    const matchedCount = counts.get(entry) ?? 0;
    if (matchedCount > 0) {
      applied.push({
        rule: entry.rule,
        reason: entry.reason,
        title: entry.title ?? null,
        expires: entry.expires ?? null,
        matchedCount,
      });
    }
  }

  return {
    kept,
    suppressed: findings.length - kept.length,
    applied,
    expired,
    unused: active.filter((entry) => !counts.has(entry)),
  };
}
