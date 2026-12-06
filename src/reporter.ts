import type { K8sReport } from "./auditor.js";

function pad(str: string, width: number): string {
  return str.length >= width ? str.slice(0, width) : str + " ".repeat(width - str.length);
}

export function formatTable(report: K8sReport): string {
  const lines: string[] = [];
  lines.push("");
  lines.push("  k8slint — Kubernetes Security & Readiness Auditor");
  lines.push("");
  lines.push(
    `  Manifests: ${report.scannedManifests} · Findings: ${report.totalFindings} (Critical: ${report.bySeverity.critical}, High: ${report.bySeverity.high}, Medium: ${report.bySeverity.medium})`
  );

  if (report.findings.length === 0) {
    lines.push("");
    lines.push("  No Kubernetes manifest issues detected.");
    lines.push("");
    return lines.join("\n");
  }

  const c1 = 10;
  const c2 = 24;
  const c3 = 24;
  const c4 = 46;
  lines.push("");
  lines.push(`┌${"─".repeat(c1 + 2)}┬${"─".repeat(c2 + 2)}┬${"─".repeat(c3 + 2)}┬${"─".repeat(c4 + 2)}┐`);
  lines.push(`│ ${pad("Severity", c1)} │ ${pad("Rule", c2)} │ ${pad("Location", c3)} │ ${pad("Issue", c4)} │`);
  lines.push(`├${"─".repeat(c1 + 2)}┼${"─".repeat(c2 + 2)}┼${"─".repeat(c3 + 2)}┼${"─".repeat(c4 + 2)}┤`);

  for (const f of report.findings) {
    const loc = `${f.file}:${f.line}`;
    lines.push(
      `│ ${pad(f.severity.toUpperCase(), c1)} │ ${pad(f.rule, c2)} │ ${pad(loc, c3)} │ ${pad(f.message, c4)} │`
    );
  }
  lines.push(`└${"─".repeat(c1 + 2)}┴${"─".repeat(c2 + 2)}┴${"─".repeat(c3 + 2)}┴${"─".repeat(c4 + 2)}┘`);
  lines.push("");
  return lines.join("\n");
}

export function formatMarkdown(report: K8sReport): string {
  const lines: string[] = [
    "## k8slint — Kubernetes Manifest Audit",
    "",
    `- **Manifests**: ${report.scannedManifests} | **Findings**: ${report.totalFindings}`,
    `- **Critical**: ${report.bySeverity.critical} | **High**: ${report.bySeverity.high} | **Medium**: ${report.bySeverity.medium}`,
    "",
  ];
  if (report.findings.length === 0) {
    lines.push("No issues detected.");
    return lines.join("\n");
  }
  lines.push("| Severity | Rule | Kind | Location | Issue | Fix |");
  lines.push("| --- | --- | --- | --- | --- | --- |");
  for (const f of report.findings) {
    lines.push(
      `| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.kind} | \`${f.file}:${f.line}\` | ${f.message} | ${f.fix} |`
    );
  }
  return lines.join("\n");
}

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function formatHtml(report: K8sReport): string {
  const rows = report.findings
    .map(
      (f) =>
        `<tr><td><span class="badge ${f.severity}">${esc(f.severity.toUpperCase())}</span></td><td><code>${esc(f.rule)}</code></td><td>${esc(f.kind)}</td><td><code>${esc(f.file)}:${f.line}</code></td><td>${esc(f.message)}</td><td>${esc(f.fix)}</td></tr>`
    )
    .join("\n");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>k8slint Audit Report</title>
<style>
  body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:32px}
  .card{max-width:1120px;margin:0 auto;background:#1e293b;border-radius:12px;padding:24px}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:16px}
  th,td{text-align:left;padding:10px;border-bottom:1px solid #334155}
  .badge{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
  .critical{background:#dc2626;color:#fff}.high{background:#ea580c;color:#fff}.medium{background:#ca8a04;color:#fff}
  code{background:#0f172a;padding:2px 5px;border-radius:4px}
</style></head><body><div class="card">
<h1>k8slint — Kubernetes Manifest Audit Report</h1>
<p>Manifests: <strong>${report.scannedManifests}</strong> · Critical: <strong>${report.bySeverity.critical}</strong> · High: <strong>${report.bySeverity.high}</strong> · Medium: <strong>${report.bySeverity.medium}</strong></p>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Kind</th><th>Location</th><th>Issue</th><th>Fix</th></tr></thead>
<tbody>${rows || '<tr><td colspan="6">No issues detected.</td></tr>'}</tbody></table>
</div></body></html>`;
}
