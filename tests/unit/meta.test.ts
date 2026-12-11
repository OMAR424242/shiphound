import { describe, expect, it } from 'vitest';
import { REPO_URL, VERSION } from '../../src/core/meta.js';

describe('meta', () => {
  it('exposes a semver-looking VERSION', () => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('exposes a GitHub REPO_URL', () => {
    expect(REPO_URL.startsWith('https://github.com/')).toBe(true);
  });
});
