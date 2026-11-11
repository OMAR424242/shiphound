import { describe, expect, it } from 'vitest';
import { sanitize } from '../../src/core/sanitize.js';

describe('sanitize', () => {
  it('removes control characters including ESC, CR, LF, TAB, DEL and C1', () => {
    const out = sanitize('a\u001b[31mb\nc\rd\te\u007ff\u0085g');
    expect(out).toBe('a[31mbcdefg');
  });

  it('keeps ordinary text such as workflow-command lookalikes', () => {
    expect(sanitize('::error::x')).toBe('::error::x');
  });

  it('truncates to exactly max characters ending with an ellipsis', () => {
    const out = sanitize('x'.repeat(300));
    expect(out).toHaveLength(200);
    expect(out.endsWith('…')).toBe(true);
    expect(sanitize('x'.repeat(200))).toHaveLength(200);
    expect(sanitize('x'.repeat(200)).endsWith('…')).toBe(false);
  });

  it('does not split a surrogate pair when truncating', () => {
    const out = sanitize('a' + '😀'.repeat(10), 3);
    expect(out).toBe('a…');
    expect(out).not.toMatch(/[\ud800-\udfff]/);
  });
});
