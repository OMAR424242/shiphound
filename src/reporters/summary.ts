import { sanitize } from '../core/sanitize.js';
import type { Severity } from '../core/types.js';
import type { ScanReport } from './terminal.js';

const MAX_ROWS = 200;

/** Neutralizes Markdown and HTML specials in an already-sanitized, single-line string. */
export function escapeMarkdown(text: string): string {
  return text
    .replace(/[\\|`*_[\]#]/g, (c) => `\\${c}`)
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

const cell = (value: string, max = 200): string => escapeMarkdown(sanitize(value, max));

export function renderSummary(report: ScanReport): string {
  const lines: string[] = ['## shiphound', ''];
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  let notes = 0;
  for (const f of report.findings) {
    if (f.diagnostic === true) notes += 1;
    else counts[f.severity] += 1;
  }
  const total = counts.critical + counts.high + counts.medium + counts.low;

  if (report.findings.length === 0) {
    lines.push('No findings');
  } else {
    let summary = `${total} findings: ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low`;
    if (notes > 0) summary += `, ${notes} notes`;
    lines.push(
      summary,
      '',
      '| Severity | Rule | Location | Message |',
      '| --- | --- | --- | --- |',
    );
    for (const f of report.findings.slice(0, MAX_ROWS)) {
      const severity = f.diagnostic === true ? 'note' : f.severity;
      // the backticks are ours; the repo-derived path is escaped inside the code span
      // as plain text instead, so a hostile name cannot close the span early
      const location = `\`${sanitize(f.file).replace(/[`|\\<>]/g, '·')}:${f.line}\``;
      lines.push(`| ${severity} | ${cell(f.ruleId)} | ${location} | ${cell(f.message)} |`);
    }
    if (report.findings.length > MAX_ROWS) {
      lines.push('', `… and ${report.findings.length - MAX_ROWS} more`);
    }
  }

  if (report.unverified.length > 0) {
    lines.push('', '### Unverified packages (could not be checked)', '');
    for (const u of report.unverified.slice(0, MAX_ROWS)) {
      lines.push(`- ${u.ecosystem} ${cell(u.name)} (${u.reason})`);
    }
    if (report.unverified.length > MAX_ROWS) {
      lines.push('', `… and ${report.unverified.length - MAX_ROWS} more`);
    }
  }

  if (report.configNotes.length > 0) {
    lines.push('', '### Config changes', '');
    for (const n of report.configNotes) lines.push(`- ${cell(n)}`);
  }

  lines.push('', `Scanned ${report.filesScanned} files.`, '');
  return lines.join('\n');
}
