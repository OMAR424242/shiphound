import { describe, expect, it } from 'vitest';
import { countBlocking, exitCode, severityRank } from '../../src/core/exit.js';
import type { Finding, Severity } from '../../src/core/types.js';

const f = (ruleId: string, severity: Severity, diagnostic?: boolean): Finding => ({
  ruleId,
  severity,
  message: 'm',
  file: 'f',
  line: 1,
  fingerprint: 'x',
  ...(diagnostic ? { diagnostic } : {}),
});
const opts = { failOn: 'high' as Severity, strictNetwork: false };

describe('severityRank', () => {
  it('orders low to critical', () => {
    expect(['low', 'medium', 'high', 'critical'].map((s) => severityRank(s as Severity))).toEqual([
      0, 1, 2, 3,
    ]);
  });
});

describe('exitCode', () => {
  it('returns 0 for no findings', () => {
    expect(exitCode([], opts)).toBe(0);
  });
  it('fails at or above failOn only', () => {
    expect(exitCode([f('r', 'high')], opts)).toBe(1);
    expect(exitCode([f('r', 'critical')], opts)).toBe(1);
    expect(exitCode([f('r', 'medium')], opts)).toBe(0);
  });
  it('never fails on parse-error', () => {
    expect(exitCode([f('parse-error', 'critical', true)], opts)).toBe(0);
  });
  it('always fails on scan-incomplete, whatever failOn (I3)', () => {
    const l = [f('scan-incomplete', 'high', true)];
    expect(exitCode(l, { ...opts, failOn: 'critical' })).toBe(1);
    expect(countBlocking(l, { ...opts, failOn: 'critical' })).toBe(1);
  });
  it('fails on lookup-unverified only with strictNetwork', () => {
    const l = [f('lookup-unverified', 'low', true)];
    expect(exitCode(l, opts)).toBe(0);
    expect(exitCode(l, { ...opts, strictNetwork: true })).toBe(1);
  });
  it('always fails on rule-error', () => {
    expect(exitCode([f('rule-error', 'low', true)], opts)).toBe(1);
  });
});

describe('countBlocking', () => {
  it('counts findings at or above the threshold only', () => {
    const l = [f('a', 'critical'), f('b', 'high'), f('c', 'medium')];
    expect(countBlocking(l, opts)).toBe(2);
    expect(countBlocking(l, { ...opts, failOn: 'low' })).toBe(3);
    expect(countBlocking(l, { ...opts, failOn: 'critical' })).toBe(1);
  });
  it('ignores diagnostics', () => {
    expect(countBlocking([f('parse-error', 'critical', true)], opts)).toBe(0);
  });
  it('counts rule-error regardless of severity', () => {
    expect(countBlocking([f('rule-error', 'low', true)], opts)).toBe(1);
  });
  it('counts lookup-unverified only under strictNetwork', () => {
    const l = [f('lookup-unverified', 'low', true), f('lookup-unverified', 'low', true)];
    expect(countBlocking(l, opts)).toBe(0);
    expect(countBlocking(l, { ...opts, strictNetwork: true })).toBe(2);
  });
});
