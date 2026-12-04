import { validateReportFile } from './validate-report.js';

interface FindingLike {
  ruleId: string;
  title: string;
  evidence: Record<string, unknown>;
}

/** Cookie names listed in a finding's evidence, sorted. Names may be plain strings or objects with a name. */
function cookieNames(evidence: Record<string, unknown>): string[] {
  const cookies = evidence['cookies'];
  if (!Array.isArray(cookies)) return [];

  const names: string[] = [];
  for (const cookie of cookies) {
    if (typeof cookie === 'string') {
      names.push(cookie);
    } else if (typeof cookie === 'object' && cookie !== null) {
      const name = (cookie as { name?: unknown }).name;
      if (typeof name === 'string') names.push(name);
    }
  }
  return names.sort();
}

/**
 * What makes one finding the same as another across scans: the rule, the title
 * (which already names the port for TCP findings) and the cookie names. The
 * description and the rest of the evidence are left out on purpose, because
 * they hold numbers that change between scans, such as days until expiry.
 */
export function findingKey(finding: FindingLike): string {
  return JSON.stringify([finding.ruleId, finding.title, cookieNames(finding.evidence)]);
}

export type BaselineOutcome =
  { ok: true; keys: Set<string>; target: string } | { ok: false; error: string };

/** Reads an earlier report and returns the keys of its findings. Never throws. */
export async function loadBaseline(filePath: string): Promise<BaselineOutcome> {
  const outcome = await validateReportFile(filePath);
  if (!outcome.ok) return { ok: false, error: outcome.error };

  return {
    ok: true,
    keys: new Set(outcome.report.findings.map(findingKey)),
    target: outcome.report.target,
  };
}

/** Splits findings into the ones not in the baseline and a count of the known ones. */
export function excludeKnown<T extends FindingLike>(
  findings: readonly T[],
  keys: ReadonlySet<string>,
): { fresh: T[]; known: number } {
  const fresh = findings.filter((finding) => !keys.has(findingKey(finding)));
  return { fresh, known: findings.length - fresh.length };
}
