// Writes the rule table in README.md (between the rules:start and rules:end markers) from
// allRules. `--check` exits 1 if the committed table differs. The rules use NodeNext-style
// `.js` imports that Node's type stripping cannot resolve to `.ts`, so esbuild bundles
// src/rules/index.ts to a throwaway file first.
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { build } from 'esbuild';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const START = '<!-- rules:start -->';
export const END = '<!-- rules:end -->';

/** Markdown table, padded the way Prettier formats it so `format:check` stays green. */
export function renderRuleTable(rules) {
  const rows = [
    ['Rule', 'Default severity', 'What it detects'],
    ...rules.map((r) => [`[\`${r.id}\`](#${r.docs})`, r.defaultSeverity, r.title]),
  ];
  const widths = rows[0].map((_, i) => Math.max(...rows.map((row) => row[i].length)));
  const line = (cells) => `| ${cells.map((c, i) => c.padEnd(widths[i])).join(' | ')} |`;
  const [head, ...body] = rows;
  return [
    line(head),
    `| ${widths.map((w) => '-'.repeat(w)).join(' | ')} |`,
    ...body.map(line),
  ].join('\n');
}

/** The text between the markers, or null when either marker is missing. */
export function extractRuleTable(readme) {
  const a = readme.indexOf(START);
  const b = readme.indexOf(END);
  if (a === -1 || b === -1 || b < a) return null;
  return readme.slice(a + START.length, b).trim();
}

export function spliceRuleTable(readme, table) {
  const a = readme.indexOf(START);
  const b = readme.indexOf(END);
  if (a === -1 || b === -1 || b < a) throw new Error(`README.md needs ${START} and ${END} markers`);
  return `${readme.slice(0, a + START.length)}\n\n${table}\n\n${readme.slice(b)}`;
}

async function loadRules(root) {
  const out = join(root, 'node_modules', `.shiphound-rules-${process.pid}.mjs`);
  try {
    await build({
      entryPoints: [join(root, 'src/rules/index.ts')],
      outfile: out,
      bundle: true,
      packages: 'external',
      format: 'esm',
      platform: 'node',
      logLevel: 'silent',
    });
    return (await import(pathToFileURL(out).href)).allRules;
  } finally {
    rmSync(out, { force: true });
  }
}

async function main() {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const target = join(root, 'README.md');
  const allRules = await loadRules(root);
  const current = readFileSync(target, 'utf8');
  const next = spliceRuleTable(current, renderRuleTable(allRules));

  if (process.argv.includes('--check')) {
    if (current !== next) {
      console.error('README.md rule table is out of date. Run `npm run docs`.');
      process.exit(1);
    }
  } else {
    writeFileSync(target, next);
    console.log('updated rule table in README.md');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
