import { describe, expect, it } from 'vitest';
import type { Finding } from '../../src/core/types.js';
import { renderSummary } from '../../src/reporters/summary.js';
import type { ScanReport } from '../../src/reporters/terminal.js';

const finding = (over: Partial<Finding> = {}): Finding => ({
  ruleId: 'supabase/rls-disabled',
  severity: 'critical',
  message: 'Table has no RLS',
  file: 'supabase/migrations/001.sql',
  line: 3,
  fingerprint: 'fp',
  ...over,
});
const report = (over: Partial<ScanReport> = {}): ScanReport => ({
  findings: [],
  unverified: [],
  filesScanned: 4,
  configNotes: [],
  ...over,
});
const pipes = (line: string): number => (line.match(/(?<!\\)\|/g) ?? []).length;

describe('renderSummary', () => {
  it('renders a heading, counts and a table', () => {
    const md = renderSummary(report({ findings: [finding(), finding({ severity: 'low' })] }));
    expect(md).toContain('## shiphound');
    expect(md).toContain('2 findings: 1 critical, 0 high, 0 medium, 1 low');
    expect(md).toContain('| Severity | Rule | Location | Message |');
    expect(md).toContain('`supabase/migrations/001.sql:3`');
    expect(md).toContain('Scanned 4 files.');
  });

  it('says No findings for a clean report', () => {
    const md = renderSummary(report());
    expect(md).toContain('No findings');
    expect(md).not.toContain('| Severity');
  });

  it('keeps the table intact for hostile repo-derived strings', () => {
    const hostile = 'a|b<script>alert(1)</script>`c\n::error::pwned\\*_[x](y)#';
    const md = renderSummary(
      report({
        findings: [
          finding({ file: hostile, message: hostile, ruleId: hostile }),
          finding({ file: 'ok.sql', message: 'fine' }),
        ],
        unverified: [{ ecosystem: 'npm', name: hostile, reason: 'timeout' }],
        configNotes: [hostile],
      }),
    );
    expect(md).not.toContain('<script>');
    expect(md).not.toMatch(/^::error::/m);
    const rows = md.split('\n').filter((l) => l.startsWith('| '));
    expect(rows).toHaveLength(4);
    const expected = pipes(rows[0] ?? '');
    for (const r of rows) expect(pipes(r), r).toBe(expected);
    // no raw newline survived into any list item or row
    expect(md.split('\n').filter((l) => l.includes('pwned'))).toHaveLength(3);
  });

  it('caps the table at 200 rows with a count of the rest', () => {
    const findings = Array.from({ length: 205 }, (_, i) => finding({ line: i + 1 }));
    const md = renderSummary(report({ findings }));
    expect(md.split('\n').filter((l) => l.startsWith('| critical'))).toHaveLength(200);
    expect(md).toContain('… and 5 more');
  });

  it('lists unverified packages and config changes', () => {
    const md = renderSummary(
      report({
        unverified: [{ ecosystem: 'pypi', name: 'left_pad', reason: 'timeout' }],
        configNotes: ['Rule supabase/public-bucket is disabled'],
      }),
    );
    expect(md).toContain('### Unverified packages');
    expect(md).toContain('left\\_pad');
    expect(md).toContain('### Config changes');
    expect(md).toContain('Rule supabase/public-bucket is disabled');
  });

  it('caps the unverified list at 200 entries', () => {
    const unverified = Array.from({ length: 203 }, (_, i) => ({
      ecosystem: 'npm' as const,
      name: `pkg${i}`,
      reason: 'timeout' as const,
    }));
    const md = renderSummary(report({ unverified }));
    expect(md.split('\n').filter((l) => l.startsWith('- npm '))).toHaveLength(200);
    expect(md).toContain('… and 3 more');
  });
});
