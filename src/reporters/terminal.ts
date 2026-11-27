import { sanitize } from '../core/sanitize.js';
import type { Finding, Severity } from '../core/types.js';
import type { Ecosystem, UnverifiedReason } from '../registry/types.js';

export interface ScanReport {
  findings: Finding[];
  unverified: Array<{ ecosystem: Ecosystem; name: string; reason: UnverifiedReason }>;
  filesScanned: number;
  configNotes: string[];
}

const ESC = '\u001b[';
const wrap = (on: boolean, open: string, text: string): string =>
  on ? `${ESC}${open}m${text}${ESC}0m` : text;

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: '1;31',
  high: '31',
  medium: '33',
  low: '36',
};
const DIM = '2';
const BOLD = '1';

export function renderTerminal(report: ScanReport, opts: { color: boolean }): string {
  const { color } = opts;
  const lines: string[] = [];
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  let notes = 0;

  let currentFile: string | undefined;
  for (const finding of report.findings) {
    if (finding.file !== currentFile) {
      currentFile = finding.file;
      lines.push(wrap(color, BOLD, `File: ${sanitize(finding.file)}`));
    }
    const diagnostic = finding.diagnostic === true;
    if (diagnostic) notes += 1;
    else counts[finding.severity] += 1;
    const label = (diagnostic ? 'NOTE' : finding.severity.toUpperCase()).padEnd(8);
    const style = diagnostic ? DIM : SEVERITY_STYLE[finding.severity];
    lines.push(
      `  ${finding.line}  ${wrap(color, style, label)}  ${sanitize(finding.ruleId)}  ${sanitize(finding.message, 200)}`,
    );
    if (finding.hint !== undefined) {
      lines.push(`      ${color ? '→' : '->'} ${sanitize(finding.hint, 200)}`);
    }
  }

  const total = counts.critical + counts.high + counts.medium + counts.low;
  if (report.findings.length === 0) {
    lines.push('No findings');
  } else {
    if (lines.length > 0) lines.push('');
    let summary = `${total} findings: ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low`;
    if (notes > 0) summary += `, ${notes} notes`;
    lines.push(summary);
  }

  if (report.unverified.length > 0) {
    lines.push('', 'Unverified packages (could not be checked)');
    for (const u of report.unverified) {
      lines.push(`  ${u.ecosystem}  ${sanitize(u.name)}  (${u.reason})`);
    }
  }

  if (report.configNotes.length > 0) {
    lines.push('', 'Config changes');
    for (const n of report.configNotes) lines.push(`  ${sanitize(n)}`);
  }

  lines.push('', `Scanned ${report.filesScanned} files.`);
  return lines.join('\n');
}
