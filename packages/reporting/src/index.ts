import type { Finding, ScanSummary } from '../../shared/src/index.js';

export function toJsonReport(summary: ScanSummary, findings: Finding[]): string {
  return JSON.stringify({ summary, findings }, null, 2);
}

export function toHtmlReport(summary: ScanSummary, findings: Finding[]): string {
  const rows = findings
    .map(
      (f) =>
        `<tr><td>${f.risk.toUpperCase()}</td><td>${f.title}</td><td>${f.endpoint}</td><td>${f.cvss.toFixed(
          1
        )}</td><td>${f.owasp ?? '-'} / ${f.owaspApi ?? '-'}</td></tr>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Security Check Report ${summary.scanId}</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 24px; color: #111827; }
      h1 { margin-bottom: 6px; }
      .muted { color: #6b7280; margin-bottom: 16px; }
      .cards { display: grid; grid-template-columns: repeat(5, minmax(90px, 1fr)); gap: 10px; margin-bottom: 16px; }
      .card { border: 1px solid #e5e7eb; border-radius: 8px; padding: 10px; text-align: center; }
      table { width: 100%; border-collapse: collapse; }
      th, td { border: 1px solid #e5e7eb; padding: 8px; text-align: left; }
      th { background: #f9fafb; }
    </style>
  </head>
  <body>
    <h1>Security Check Report</h1>
    <div class="muted">Scan ID: ${summary.scanId} • Status: ${summary.status}</div>
    <div class="cards">
      <div class="card"><strong>Critical</strong><div>${summary.totals.critical}</div></div>
      <div class="card"><strong>High</strong><div>${summary.totals.high}</div></div>
      <div class="card"><strong>Medium</strong><div>${summary.totals.medium}</div></div>
      <div class="card"><strong>Low</strong><div>${summary.totals.low}</div></div>
      <div class="card"><strong>Info</strong><div>${summary.totals.info}</div></div>
    </div>
    <table>
      <thead>
        <tr>
          <th>Risk</th>
          <th>Finding</th>
          <th>Endpoint</th>
          <th>CVSS</th>
          <th>Mapping</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  </body>
</html>`;
}
