import { parse } from 'smol-toml';
import { fingerprint } from '../core/fingerprint.js';
import type { BucketInfo, Finding, ScannedFile } from '../core/types.js';

const HEADER = /^\s*\[\s*storage\s*\.\s*buckets\s*\.\s*(.+?)\s*\]\s*(?:#.*)?$/;

/** 1-based line of the exact `[storage.buckets.<id>]` header (bare or quoted id), else 1. */
function headerLine(lines: string[], id: string): number {
  const forms = new Set([id, `"${id}"`, `'${id}'`]);
  const idx = lines.findIndex((l) => {
    const key = HEADER.exec(l)?.[1];
    return key !== undefined && forms.has(key);
  });
  return idx + 1 || 1;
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
  const lines = file.text.split(/\r?\n/);
  const buckets: BucketInfo[] = [];
  for (const [id, cfg] of Object.entries(table)) {
    if (!isRecord(cfg)) continue;
    const pub = cfg.public ?? false;
    if (typeof pub !== 'boolean') continue;
    buckets.push({ id, public: pub, at: { file: file.path, line: headerLine(lines, id) } });
  }
  return { buckets, diagnostics: [] };
}
