/**
 * Minimal, zero-dependency Sentinel dashboard assets.
 * All report fields (including untrusted target evidence) are rendered strictly
 * via `textContent` and `document.createElement` — never as HTML.
 */
export interface DashboardAssets {
  html: string;
  js: string;
}

export const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sentinel Dashboard</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #ffffff;
      --fg: #1a1a1a;
      --muted: #5c5c5c;
      --border: #d8d8d8;
      --card: #f6f6f6;
      --high: #b3261e;
      --medium: #b45309;
      --low: #8a6d00;
      --informational: #1d5fa8;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #14161a;
        --fg: #e8e8e8;
        --muted: #a0a0a0;
        --border: #33363c;
        --card: #1c1f24;
        --high: #ff8a80;
        --medium: #ffb454;
        --low: #e6c85c;
        --informational: #7db7f0;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0 auto;
      max-width: 68rem;
      padding: 2rem 1rem;
      background: var(--bg);
      color: var(--fg);
      font: 15px/1.5 system-ui, sans-serif;
    }
    h1 { margin: 0 0 0.25rem; font-size: 1.6rem; }
    .meta { color: var(--muted); margin: 0 0 1.5rem; }
    .layout { display: grid; grid-template-columns: minmax(14rem, 19rem) 1fr; gap: 1.5rem; }
    @media (max-width: 720px) { .layout { grid-template-columns: 1fr; } }
    .panel {
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 1rem;
      background: var(--card);
    }
    .report-item {
      display: block;
      width: 100%;
      text-align: left;
      margin: 0 0 0.5rem;
      padding: 0.65rem 0.75rem;
      border: 1px solid var(--border);
      border-radius: 0.4rem;
      background: var(--bg);
      color: var(--fg);
      cursor: pointer;
      font: inherit;
    }
    .report-item:hover { border-color: var(--informational); }
    .finding {
      border: 1px solid var(--border);
      border-left-width: 0.35rem;
      border-radius: 0.4rem;
      padding: 0.75rem 1rem;
      margin: 0.75rem 0;
      background: var(--bg);
    }
    .sev-high { border-left-color: var(--high); }
    .sev-medium { border-left-color: var(--medium); }
    .sev-low { border-left-color: var(--low); }
    .sev-informational { border-left-color: var(--informational); }
    pre {
      overflow-x: auto;
      padding: 0.6rem;
      border: 1px solid var(--border);
      border-radius: 0.35rem;
      background: var(--card);
      font: 0.85rem/1.4 ui-monospace, monospace;
    }
  </style>
</head>
<body>
  <h1>Sentinel Dashboard</h1>
  <p class="meta">Stored reports and evidence-first findings. Evidence is always rendered as plain text.</p>
  <main class="layout">
    <section class="panel" aria-label="Reports">
      <h2>Reports</h2>
      <div id="report-list"></div>
    </section>
    <section class="panel" aria-label="Report details">
      <h2>Details</h2>
      <div id="report-detail"></div>
    </section>
  </main>
  <script src="/app.js"></script>
</body>
</html>
`;

export const DASHBOARD_JS = `'use strict';

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function renderReportDetail(container, stored) {
  clear(container);
  const report = stored.report;
  container.appendChild(el('h3', report.target));
  container.appendChild(
    el(
      'p',
      'Schema ' + report.schemaVersion + ' · Started ' + report.startedAt + ' · ' + report.durationMs + ' ms',
      'meta',
    ),
  );

  if (report.findings.length === 0) {
    container.appendChild(el('p', 'No findings observed.'));
  } else {
    for (const finding of report.findings) {
      const card = el('article', undefined, 'finding sev-' + finding.severity);
      card.appendChild(el('strong', finding.ruleId + ': ' + finding.title));
      card.appendChild(el('p', 'Severity: ' + finding.severity, 'meta'));
      card.appendChild(el('p', finding.description));
      card.appendChild(el('pre', JSON.stringify(finding.evidence, null, 2)));
      card.appendChild(el('p', 'Remediation: ' + finding.remediation));
      container.appendChild(card);
    }
  }

  if (report.errors.length > 0) {
    container.appendChild(el('h3', 'Checks that did not complete'));
    const list = el('ul');
    for (const err of report.errors) {
      list.appendChild(el('li', err.module + ': ' + err.code + ' (' + err.message + ')'));
    }
    container.appendChild(list);
  }
}

async function loadReports() {
  const listEl = document.getElementById('report-list');
  const detailEl = document.getElementById('report-detail');
  if (!listEl || !detailEl) return;

  clear(listEl);
  clear(detailEl);
  detailEl.appendChild(el('p', 'Select a report to inspect its findings and evidence.', 'meta'));

  const response = await fetch('/reports');
  if (!response.ok) {
    listEl.appendChild(el('p', 'Failed to load reports (' + response.status + ').'));
    return;
  }
  const data = await response.json();
  if (!Array.isArray(data.reports) || data.reports.length === 0) {
    listEl.appendChild(el('p', 'No reports stored yet.', 'meta'));
    return;
  }

  for (const summary of data.reports) {
    const button = el(
      'button',
      summary.target + ' (' + summary.findingCounts.total + ' findings, ' + summary.errorCount + ' errors)',
      'report-item',
    );
    button.type = 'button';
    button.addEventListener('click', async () => {
      const detailRes = await fetch('/reports/' + encodeURIComponent(summary.id));
      if (!detailRes.ok) {
        clear(detailEl);
        detailEl.appendChild(el('p', 'Failed to load report details.'));
        return;
      }
      renderReportDetail(detailEl, await detailRes.json());
    });
    listEl.appendChild(button);
  }
}

loadReports().catch(() => {
  const listEl = document.getElementById('report-list');
  if (listEl) {
    clear(listEl);
    listEl.appendChild(el('p', 'Unable to connect to Sentinel API.'));
  }
});
`;

export function getDashboardAssets(): DashboardAssets {
  return { html: DASHBOARD_HTML, js: DASHBOARD_JS };
}
