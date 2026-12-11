import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { extractRuleTable, renderRuleTable } from '../../scripts/gen-rule-docs.mjs';
import { allRules } from '../../src/rules/index.js';

const readme = readFileSync(
  join(dirname(fileURLToPath(import.meta.url)), '../../README.md'),
  'utf8',
);

/** GitHub's heading anchor: lowercase, drop punctuation except - and _, spaces become -. */
function githubSlug(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\p{M}\s_-]/gu, '')
    .replace(/ /g, '-');
}

function headings(markdown: string): string[] {
  const out: string[] = [];
  let fenced = false;
  for (const line of markdown.split('\n')) {
    if (line.startsWith('```')) fenced = !fenced;
    if (fenced) continue;
    const m = /^#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (m?.[1]) out.push(m[1]);
  }
  return out;
}

describe('githubSlug', () => {
  it('slugs a rule id like GitHub does', () => {
    expect(githubSlug('supabase/rls-disabled')).toBe('supabaserls-disabled');
    expect(githubSlug('Network and privacy')).toBe('network-and-privacy');
  });
});

describe('README rule docs', () => {
  it('has a rule table equal to the one generated from allRules', () => {
    expect(extractRuleTable(readme)).toBe(renderRuleTable(allRules));
  });

  it.each(allRules.map((r) => [r.id, r.docs] as const))(
    'has a heading for %s whose slug is %s',
    (id, docs) => {
      expect(githubSlug(id)).toBe(docs);
      expect(headings(readme).map(githubSlug)).toContain(docs);
    },
  );

  it('has a Diagnostics heading for SARIF helpUri', () => {
    expect(headings(readme).map(githubSlug)).toContain('diagnostics');
  });
});
