import { readFileSync } from 'node:fs';
import { Ajv } from 'ajv';
import addFormats from 'ajv-formats';
import { describe, expect, it } from 'vitest';
import type { Finding, Rule, Severity } from '../../src/core/types.js';
import { renderSarif } from '../../src/reporters/sarif.js';
import type { ScanReport } from '../../src/reporters/terminal.js';
import { allRules } from '../../src/rules/index.js';

const schema = JSON.parse(
  readFileSync(new URL('../fixtures/sarif-schema-2.1.0.json', import.meta.url), 'utf8'),
) as object;
const ajv = new Ajv({ strict: false, allErrors: true });
addFormats.default(ajv);
const validate = ajv.compile(schema);

const opts = { repoUrl: 'https://example.test/shiphound', version: '1.2.3' };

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
function report(findings: Finding[] = []): ScanReport {
  return { findings, unverified: [], filesScanned: 0, configNotes: [] };
}
function rule(id: string, defaultSeverity: Severity): Rule {
  return { id, title: `Title ${id}`, defaultSeverity, docs: `${id}-docs`, check: () => [] };
}
function expectValid(log: object): void {
  const ok = validate(log);
  expect(ok, JSON.stringify(validate.errors)).toBe(true);
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const render = (r: ScanReport, rules: Rule[] = allRules): Any => renderSarif(r, rules, opts);

describe('renderSarif', () => {
  it('validates against the SARIF 2.1.0 schema and has the expected envelope', () => {
    const log = render(
      report([f({ hint: 'do it' }), f({ ruleId: 'parse-error', diagnostic: true })]),
    );
    expectValid(log);
    expect(log.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(log.version).toBe('2.1.0');
    expect(log.runs).toHaveLength(1);
    expect(log.runs[0].tool.driver).toMatchObject({
      name: 'shiphound',
      version: '1.2.3',
      informationUri: opts.repoUrl,
    });
    expect(log.runs[0].originalUriBaseIds).toEqual({ '%SRCROOT%': { uri: 'file:///' } });
  });

  it('empty report is valid with results: []', () => {
    const log = render(report());
    expectValid(log);
    expect(log.runs[0].results).toEqual([]);
  });

  it('maps severity to level', () => {
    const sev: Severity[] = ['critical', 'high', 'medium', 'low'];
    const log = render(report(sev.map((severity) => f({ severity }))));
    expect(log.runs[0].results.map((r: Any) => r.level)).toEqual([
      'error',
      'error',
      'warning',
      'note',
    ]);
  });

  it('uses pseudo-rule levels for diagnostics', () => {
    const log = render(
      report([
        f({ ruleId: 'parse-error', diagnostic: true, severity: 'low' }),
        f({ ruleId: 'lookup-unverified', diagnostic: true, severity: 'high' }),
        f({ ruleId: 'rule-error', diagnostic: true, severity: 'low', file: '.' }),
      ]),
    );
    expectValid(log);
    expect(log.runs[0].results.map((r: Any) => r.level)).toEqual(['warning', 'note', 'error']);
  });

  it('emits security-severity, tags, titles and helpUri per rule', () => {
    const rules = [
      rule('r-crit', 'critical'),
      rule('r-high', 'high'),
      rule('r-med', 'medium'),
      rule('r-low', 'low'),
    ];
    const log = render(report(), rules);
    expectValid(log);
    const driverRules = log.runs[0].tool.driver.rules as Any[];
    expect(driverRules.slice(0, 4).map((r) => r.properties['security-severity'])).toEqual([
      '9.5',
      '8.0',
      '5.5',
      '3.0',
    ]);
    expect(driverRules.slice(0, 4).map((r) => r.defaultConfiguration.level)).toEqual([
      'error',
      'error',
      'warning',
      'note',
    ]);
    expect(driverRules[0]).toMatchObject({
      id: 'r-crit',
      shortDescription: { text: 'Title r-crit' },
      helpUri: `${opts.repoUrl}#r-crit-docs`,
      properties: { tags: ['security'] },
    });
  });

  it('includes the four pseudo-rules without security-severity', () => {
    const log = render(report());
    const driverRules = log.runs[0].tool.driver.rules as Any[];
    expect(driverRules).toHaveLength(allRules.length + 4);
    const pseudo = Object.fromEntries(driverRules.slice(allRules.length).map((r) => [r.id, r]));
    expect(Object.keys(pseudo)).toEqual([
      'parse-error',
      'lookup-unverified',
      'rule-error',
      'scan-incomplete',
    ]);
    expect(pseudo['parse-error']).toMatchObject({
      shortDescription: { text: 'File could not be parsed' },
      defaultConfiguration: { level: 'warning' },
      helpUri: `${opts.repoUrl}#diagnostics`,
    });
    expect(pseudo['lookup-unverified']).toMatchObject({
      shortDescription: { text: 'Registry lookup was inconclusive' },
      defaultConfiguration: { level: 'note' },
    });
    expect(pseudo['rule-error']).toMatchObject({
      shortDescription: { text: 'A rule crashed' },
      defaultConfiguration: { level: 'error' },
    });
    expect(pseudo['scan-incomplete']).toMatchObject({
      defaultConfiguration: { level: 'error' },
      helpUri: `${opts.repoUrl}#diagnostics`,
    });
    for (const p of Object.values(pseudo) as Any[]) {
      expect(p.properties?.['security-severity']).toBeUndefined();
    }
  });

  it('rule-error result validates and its rule is in driver.rules', () => {
    const log = render(report([f({ ruleId: 'rule-error', diagnostic: true, file: '.', line: 0 })]));
    expectValid(log);
    const result = log.runs[0].results[0];
    const loc = result.locations[0].physicalLocation;
    expect(loc.artifactLocation.uri).toBe('.');
    expect(loc.region.startLine).toBe(1);
    expect(log.runs[0].tool.driver.rules[result.ruleIndex].id).toBe('rule-error');
  });

  it('fingerprints equal Finding.fingerprint', () => {
    const log = render(report([f({ fingerprint: 'abc123' }), f({ fingerprint: 'def456' })]));
    expect(log.runs[0].results.map((r: Any) => r.partialFingerprints)).toEqual([
      { 'shiphound/v1': 'abc123' },
      { 'shiphound/v1': 'def456' },
    ]);
  });

  it('every result ruleId exists in driver.rules and ruleIndex points at it', () => {
    const log = render(
      report([
        ...allRules.map((r) => f({ ruleId: r.id })),
        f({ ruleId: 'parse-error', diagnostic: true }),
        f({ ruleId: 'lookup-unverified', diagnostic: true }),
      ]),
    );
    expectValid(log);
    const driverRules = log.runs[0].tool.driver.rules as Any[];
    for (const r of log.runs[0].results as Any[]) {
      expect(driverRules[r.ruleIndex].id).toBe(r.ruleId);
    }
  });

  it('uri is repo-relative with forward slashes and uriBaseId', () => {
    const log = render(report([f({ file: 'supabase/migrations/001.sql', line: 7 })]));
    const loc = log.runs[0].results[0].locations[0].physicalLocation;
    expect(loc.artifactLocation).toEqual({
      uri: 'supabase/migrations/001.sql',
      uriBaseId: '%SRCROOT%',
    });
    expect(loc.region.startLine).toBe(7);
  });

  it('percent-encodes each path segment', () => {
    const log = render(report([f({ file: 'a b/c#d.ts' })]));
    expectValid(log);
    expect(log.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      'a%20b/c%23d.ts',
    );
  });

  it('keeps a 300-char path whole (I2)', () => {
    const file = `${'d'.repeat(150)}/${'é f'.repeat(50)}.sql`;
    expect(file.length).toBeGreaterThan(300);
    const uri: string = render(report([f({ file })])).runs[0].results[0].locations[0]
      .physicalLocation.artifactLocation.uri;
    expect(uri.split('/').map(decodeURIComponent).join('/')).toBe(file);
  });

  it('does not throw on a lone surrogate in a file name (I2)', () => {
    const file = 'src/bad\ud800name.ts';
    const log = render(report([f({ file })]));
    expectValid(log);
    expect(log.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      'src/bad%EF%BF%BDname.ts',
    );
  });

  it('clamps startLine to at least 1', () => {
    const log = render(report([f({ line: 0 }), f({ line: -4 })]));
    expect(
      log.runs[0].results.map((r: Any) => r.locations[0].physicalLocation.region.startLine),
    ).toEqual([1, 1]);
  });

  it('appends the hint to the message', () => {
    const log = render(
      report([f({ message: 'Bad', hint: 'Enable RLS' }), f({ message: 'Plain' })]),
    );
    expect(log.runs[0].results.map((r: Any) => r.message.text)).toEqual([
      'Bad Fix: Enable RLS',
      'Plain',
    ]);
  });

  it('sanitizes hostile file names, messages and rule ids', () => {
    const log = render(
      report([
        f({
          file: 'evil\u001b[31m\nname.sql',
          message: 'bad\nmsg\u001b[0m ::error::x',
          hint: 'fix\r\nit',
        }),
      ]),
    );
    expectValid(log);
    const r = log.runs[0].results[0];
    expect(r.locations[0].physicalLocation.artifactLocation.uri).toBe('evil%5B31mname.sql');
    expect(r.message.text).toBe('badmsg[0m ::error::x Fix: fixit');
    expect(JSON.stringify(log)).not.toMatch(/[\u0000-\u001f]/);
  });
});
