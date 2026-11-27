import { parse } from 'smol-toml';
import { fingerprint } from '../core/fingerprint.js';
import type { BucketInfo, Finding, ScannedFile } from '../core/types.js';

const HEADER = /^\s*\[\s*storage\s*\.\s*buckets\s*\.\s*(.+?)\s*\]\s*(?:#.*)?$/;

/** First 0-based line of each `[storage.buckets.<key>]` header, keyed as written (bare or quoted). */
function headerIndex(lines: string[]): Map<string, number> {
  const index = new Map<string, number>();
  lines.forEach((l, i) => {
    const key = HEADER.exec(l)?.[1];
    if (key !== undefined && !index.has(key)) index.set(key, i);
  });
  return index;
}

/** 1-based line of the exact `[storage.buckets.<id>]` header (bare or quoted id), else 1. */
function headerLine(index: Map<string, number>, id: string): number {
  let first: number | undefined;
  for (const form of [id, `"${id}"`, `'${id}'`]) {
    const i = index.get(form);
    if (i !== undefined && (first === undefined || i < first)) first = i;
  }
  return first === undefined ? 1 : first + 1;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/** Buckets declared in `supabase/config.toml` as `[storage.buckets.<id>] public = ...`. */
export function extractTomlBuckets(file: ScannedFile): {
  buckets: BucketInfo[];
  diagnostics: Finding[];
} {
  let doc: Record<string, unknown>;
  try {
    doc = parse(file.text);
  } catch {
    return {
      buckets: [],
      diagnostics: [
        {
          ruleId: 'parse-error',
          severity: 'medium',
          diagnostic: true,
          file: file.path,
          line: 1,
          message: 'could not parse TOML; file skipped',
          fingerprint: fingerprint('parse-error', file.path, 'toml'),
        },
      ],
    };
  }
  const storage = doc.storage;
  const table = isRecord(storage) ? storage.buckets : undefined;
  if (!isRecord(table)) return { buckets: [], diagnostics: [] };
  const index = headerIndex(file.text.split(/\r?\n/));
  const buckets: BucketInfo[] = [];
  for (const [id, cfg] of Object.entries(table)) {
    if (!isRecord(cfg)) continue;
    const pub = cfg.public ?? false;
    if (typeof pub !== 'boolean') continue;
    buckets.push({ id, public: pub, at: { file: file.path, line: headerLine(index, id) } });
  }
  return { buckets, diagnostics: [] };
}
