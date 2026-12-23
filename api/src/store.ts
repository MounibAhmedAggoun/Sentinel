import { randomUUID } from 'node:crypto';
import type { Report } from '@sentinel/scanner';

export interface ReportSummary {
  id: string;
  target: string;
  schemaVersion: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  findingCounts: {
    high: number;
    medium: number;
    low: number;
    informational: number;
    total: number;
  };
  errorCount: number;
}

export interface StoredReport {
  id: string;
  report: Report;
  summary: ReportSummary;
}

export interface ReportDiff {
  target: string;
  currentId: string;
  baselineId: string;
  added: Report['findings'];
  resolved: Report['findings'];
  unchangedCount: number;
}

export function summarizeReport(id: string, report: Report): ReportSummary {
  let high = 0;
  let medium = 0;
  let low = 0;
  let informational = 0;
  for (const finding of report.findings) {
    if (finding.severity === 'high') high++;
    else if (finding.severity === 'medium') medium++;
    else if (finding.severity === 'low') low++;
    else informational++;
  }
  return {
    id,
    target: report.target,
    schemaVersion: report.schemaVersion,
    startedAt: report.startedAt,
    finishedAt: report.finishedAt,
    durationMs: report.durationMs,
    findingCounts: { high, medium, low, informational, total: report.findings.length },
    errorCount: report.errors.length,
  };
}

/**
 * Stable comparison key matching CLI baseline semantics: ruleId, title, and
 * sorted cookie names when present in evidence.
 */
export function findingKey(finding: Report['findings'][number]): string {
  const cookies = finding.evidence['cookies'];
  if (Array.isArray(cookies)) {
    const names = cookies
      .map((entry) =>
        typeof entry === 'object' && entry !== null && 'name' in entry
          ? String((entry as { name: unknown }).name)
          : '',
      )
      .filter((name) => name !== '')
      .sort();
    if (names.length > 0) return `${finding.ruleId}\0${finding.title}\0${names.join(',')}`;
  }
  return `${finding.ruleId}\0${finding.title}`;
}

export function diffReports(current: StoredReport, baseline: StoredReport): ReportDiff {
  const baselineKeys = new Set(baseline.report.findings.map(findingKey));
  const currentKeys = new Set(current.report.findings.map(findingKey));

  const added = current.report.findings.filter((f) => !baselineKeys.has(findingKey(f)));
  const resolved = baseline.report.findings.filter((f) => !currentKeys.has(findingKey(f)));
  const unchangedCount = current.report.findings.length - added.length;

  return {
    target: current.report.target,
    currentId: current.id,
    baselineId: baseline.id,
    added,
    resolved,
    unchangedCount,
  };
}

const DEFAULT_MAX_REPORTS = 100;

export class ReportStore {
  private readonly maxReports: number;
  private readonly items = new Map<string, StoredReport>();

  constructor(maxReports = DEFAULT_MAX_REPORTS) {
    this.maxReports = maxReports;
  }

  add(report: Report): StoredReport {
    const id = randomUUID();
    const stored: StoredReport = {
      id,
      report,
      summary: summarizeReport(id, report),
    };
    this.items.set(id, stored);
    // Evict oldest entries once the cap is exceeded so memory stays bounded.
    while (this.items.size > this.maxReports) {
      const oldest = this.items.keys().next().value;
      if (oldest === undefined) break;
      this.items.delete(oldest);
    }
    return stored;
  }

  list(): ReportSummary[] {
    return [...this.items.values()].map((entry) => entry.summary).reverse();
  }

  get(id: string): StoredReport | null {
    return this.items.get(id) ?? null;
  }

  latestForTarget(target: string): StoredReport | null {
    const normalized = target.toLowerCase();
    const values = [...this.items.values()];
    for (let i = values.length - 1; i >= 0; i--) {
      const entry = values[i];
      if (entry !== undefined && entry.report.target.toLowerCase() === normalized) return entry;
    }
    return null;
  }
}
