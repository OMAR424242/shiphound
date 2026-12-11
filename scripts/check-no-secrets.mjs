// Fails when a tracked file holds a key-shaped string. Prints file:line only, never the
// matched text. Usage: node scripts/check-no-secrets.mjs [cwd]
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const PATTERNS = [/eyJ[A-Za-z0-9_-]{20,}\.eyJ/, /sb_secret_[A-Za-z0-9_-]{10,}/];

const cwd = process.argv[2] ?? process.cwd();
let files;
try {
  files = execFileSync('git', ['ls-files', '-z'], {
    cwd,
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
    .toString('utf8')
    .split('\0')
    .filter(Boolean);
} catch {
  console.error('check-no-secrets: git ls-files failed');
  process.exit(2);
}

const hits = [];
for (const file of files) {
  if (file.endsWith('.wasm')) continue;
  let buf;
  try {
    buf = readFileSync(join(cwd, file));
  } catch {
    continue; // listed but absent (deleted, not yet staged)
  }
  if (buf.subarray(0, 8192).includes(0)) continue;
  buf
    .toString('utf8')
    .split('\n')
    .forEach((line, i) => {
      if (PATTERNS.some((re) => re.test(line))) hits.push(`${file}:${i + 1}`);
    });
}

if (hits.length > 0) {
  console.error(`check-no-secrets: key-shaped strings found in tracked files:\n${hits.join('\n')}`);
  process.exit(1);
}
