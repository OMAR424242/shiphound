import { describe, expect, it } from 'vitest';
import { fingerprint } from '../../src/core/fingerprint.js';

describe('fingerprint', () => {
  it('is deterministic, 32 hex chars, and key-sensitive', () => {
    const a = fingerprint('a/b', 'x.sql', 't');
    expect(a).toBe(fingerprint('a/b', 'x.sql', 't'));
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(a).not.toBe(fingerprint('a/b', 'x.sql', 'u'));
  });

  it('does not collide when fields shift across the boundary', () => {
    expect(fingerprint('a', 'bc', 'k')).not.toBe(fingerprint('ab', 'c', 'k'));
  });
});
