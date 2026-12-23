import type { ScannedFile } from '../core/types.js';

/** Directories that hold tests; nothing in them is deployed or sent to a browser. */
const TEST_DIR = /(?:^|\/)(?:tests?|__tests__|fixtures|__fixtures__)\//;
const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$/;
const SUPABASE_DIR = /(?:^|\/)supabase\//;
/** The Supabase CLI applies only the files directly inside `supabase/migrations`. */
const NESTED_MIGRATION = /(?:^|\/)supabase\/migrations\/[^/]+\//;

export const isTestPath = (path: string): boolean => TEST_DIR.test(path) || TEST_FILE.test(path);

const folderOf = (path: string): string => path.slice(0, path.lastIndexOf('/') + 1);

/** The SQL files that can describe the deployed Supabase database. */
export function deployedSql(files: ScannedFile[]): ScannedFile[] {
  const sql = files.filter((f) => f.kind === 'sql' && !TEST_DIR.test(f.path));
  const sqliteFolders = new Set(
    sql
      .filter(
        (f) => !SUPABASE_DIR.test(f.path) && (/sqlite/i.test(f.path) || /sqlite/i.test(f.text)),
      )
      .map((f) => folderOf(f.path)),
  );
  return sql.filter((f) => !NESTED_MIGRATION.test(f.path) && !sqliteFolders.has(folderOf(f.path)));
}
