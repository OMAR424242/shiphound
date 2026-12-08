import { describe, expect, it } from 'vitest';
import type { Finding } from '../../src/core/types.js';
import type { ScanReport } from '../../src/core/types.js';
import { renderTerminal } from '../../src/reporters/terminal.js';

function f(over: Partial<Finding>): Finding {
  return {
    ruleId: 'rls-disabled',
    severity: 'high',
    message: 'msg',
    file: 'a.sql',
    line: 1,
    fingerprint: 'fp',
    ...over,
  };
}

function report(over: Partial<ScanReport> = {}): ScanReport {
  return { findings: [], unverified: [], filesScanned: 0, configNotes: [], ...over };
}

const mixed = report({
  findings: [
    f({
      severity: 'critical',
      ruleId: 'service-key',
      file: 'src/a.ts',
      line: 3,
      message: 'Service key in code',
      hint: 'Move it to a server-only env var',
    }),
    f({
      severity: 'medium',
      ruleId: 'open-policy',
      file: 'src/a.ts',
      line: 10,
      message: 'Policy is USING (true)',
    }),
    f({
      severity: 'high',
      ruleId: 'rls-disabled',
      file: 'supabase/m.sql',
      line: 7,
      message: 'RLS disabled on public.users',
      hint: 'ALTER TABLE ... ENABLE ROW LEVEL SECURITY',
    }),
    f({
      severity: 'low',
      ruleId: 'young-package',
      file: 'package.json',
      line: 12,
      message: 'Package is 2 days old',
    }),
    f({
      severity: 'high',
      ruleId: 'parse-error',
      file: 'supabase/bad.sql',
      line: 1,
      message: 'Could not parse',
      diagnostic: true,
    }),
  ],
  unverified: [
    { ecosystem: 'npm', name: 'left-pad', reason: 'rate-limited' },
    { ecosystem: 'pypi', name: 'requests', reason: 'timeout' },
  ],
  filesScanned: 42,
  configNotes: ['rule rls-disabled disabled', 'open-policy severity overridden to medium'],
});

describe('renderTerminal', () => {
  it('renders a mixed report without color', () => {
    expect(renderTerminal(mixed, { color: false })).toMatchInlineSnapshot(`
      "File: src/a.ts
        3  CRITICAL  service-key  Service key in code
            -> Move it to a server-only env var
        10  MEDIUM    open-policy  Policy is USING (true)
      File: supabase/m.sql
        7  HIGH      rls-disabled  RLS disabled on public.users
            -> ALTER TABLE ... ENABLE ROW LEVEL SECURITY
      File: package.json
        12  LOW       young-package  Package is 2 days old
      File: supabase/bad.sql
        1  NOTE      parse-error  Could not parse

      4 findings: 1 critical, 1 high, 1 medium, 1 low, 1 notes

      Unverified packages (could not be checked)
        npm  left-pad  (rate-limited)
        pypi  requests  (timeout)

      Config changes
        rule rls-disabled disabled
        open-policy severity overridden to medium

      Scanned 42 files."
    `);
  });

  it('prints No findings for a clean report', () => {
    const out = renderTerminal(report({ filesScanned: 3 }), { color: false });
    expect(out).toContain('No findings');
    expect(out).toContain('Scanned 3 files.');
    expect(out).not.toContain('Unverified');
    expect(out).not.toContain('Config changes');
  });

  it('shows the unverified block only when entries exist', () => {
    expect(renderTerminal(mixed, { color: false })).toContain(
      'Unverified packages (could not be checked)\n  npm  left-pad  (rate-limited)',
    );
    expect(renderTerminal(report(), { color: false })).not.toContain('Unverified');
  });

  it('lists config notes', () => {
    const out = renderTerminal(report({ configNotes: ['rule x disabled'] }), { color: false });
    expect(out).toContain('Config changes\n  rule x disabled');
  });

  it('uses ANSI only when color is on', () => {
    expect(renderTerminal(mixed, { color: true })).toContain('\u001b[');
    expect(renderTerminal(mixed, { color: false })).not.toContain('\u001b');
  });

  it('plain output is ASCII for ASCII content', () => {
    expect(renderTerminal(mixed, { color: false })).toMatch(/^[\x0a\x20-\x7e]*$/);
  });

  it('neutralises hostile repo strings', () => {
    const hostile = report({
      findings: [
        f({
          file: 'a\u001b[2J\n::error::pwned‮exe.js',
          message: 'bad\rline two\u0000',
          hint: 'h\n::warning::x',
          ruleId: 'r\u001bid',
        }),
      ],
      unverified: [{ ecosystem: 'npm', name: 'evil\n::error::x\u001b[0m', reason: 'timeout' }],
      configNotes: ['n\n::error::note'],
      filesScanned: 1,
    });
    for (const color of [false, true]) {
      const out = renderTerminal(hostile, { color });
      const stripped = out.replace(/\u001b\[[0-9;]*m/g, '');
      expect(stripped).not.toContain('\u001b');
      expect(out).not.toContain('‮');
      expect(out).not.toContain(' ');
      expect(out).not.toContain('\r');
      for (const line of stripped.split('\n')) expect(line.startsWith('::')).toBe(false);
      // file header, finding, hint, blank, summary, blank, unverified(2), blank, config(2), blank, scanned
      expect(stripped.split('\n')).toHaveLength(13);
    }
  });

  it('never emits a line starting with a workflow command, even for a ::-named file (I1a)', () => {
    const out = renderTerminal(
      report({
        findings: [f({ file: '::warning title=x::INJECTED.sql', message: '::error::m' })],
        filesScanned: 1,
      }),
      { color: false },
    );
    expect(out.split('\n')[0]).toBe('File: ::warning title=x::INJECTED.sql');
    for (const line of out.split('\n')) expect(line).not.toMatch(/^::/);
  });
});
