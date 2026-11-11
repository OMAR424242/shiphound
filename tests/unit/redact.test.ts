import { describe, expect, it } from 'vitest';
import { redact } from '../../src/core/redact.js';

describe('redact', () => {
  it('keeps at most 6 chars and marks the rest redacted', () => {
    const out = redact('eyJhbGciOiJIUzI1NiJ9.x.y');
    expect(out).toBe('eyJhbG…[redacted]');
    expect(out).not.toContain('ciOiJ');
  });

  it('keeps short inputs whole', () => {
    expect(redact('abc')).toBe('abc…[redacted]');
    expect(redact('abcdef')).toBe('abcdef…[redacted]');
  });
});
