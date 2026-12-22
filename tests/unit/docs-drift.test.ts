import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { extractRuleTable, renderRuleTable } from '../../scripts/gen-rule-docs.mjs';
import { allRules } from '../../src/rules/index.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '../..');
const readme = readFileSync(join(root, 'README.md'), 'utf8');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string };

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

describe('README release references', () => {
  it('pins the Action example to the tag of the current package version', () => {
    const refs = [...readme.matchAll(/OMAR424242\/shiphound@(\S+)/g)].map((m) => m[1]);
    expect(refs).toEqual([`v${pkg.version}`]);
  });

  it('does not claim the package is unpublished', () => {
    expect(readme).not.toMatch(/not published|No release tag exists/i);
  });
});

describe('Claude skill', () => {
  const skill = () => readFileSync(join(root, 'skills/shiphound/SKILL.md'), 'utf8');

  it('has frontmatter with the matching name and a description within the spec limit', () => {
    const frontmatter = /^---\n([\s\S]*?)\n---\n/.exec(skill())?.[1] ?? '';
    expect(/^name: (.+)$/m.exec(frontmatter)?.[1]).toBe('shiphound');
    const description = /^description: (.+)$/m.exec(frontmatter)?.[1] ?? '';
    expect(description.length).toBeGreaterThan(0);
    expect(description.length).toBeLessThanOrEqual(1024);
  });

  it.each(allRules.map((r) => r.id))('explains how to fix %s', (id) => {
    expect(skill()).toContain(`\`${id}\``);
  });
});
