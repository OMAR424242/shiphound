import { hasSqlDetails, parse } from '@libpg-query/parser';
import type { ParseResult } from '@pgsql/types';

export interface PgStatement {
  /** Parse-tree node keyed by its type, e.g. `{ CreateStmt: {...} }`. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  node: Record<string, any>;
  /** 1-based line on which the statement starts. */
  line: number;
}

export class SqlParseError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'SqlParseError';
  }
}

/** Advance past whitespace and SQL comments (`--` and nested block comments). */
function skipTrivia(sql: string, from: number): number {
  let i = from;
  while (i < sql.length) {
    const c = sql[i];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f') {
      i++;
    } else if (c === '-' && sql[i + 1] === '-') {
      const nl = sql.indexOf('\n', i);
      i = nl === -1 ? sql.length : nl + 1;
    } else if (c === '/' && sql[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < sql.length && depth > 0) {
        if (sql[i] === '/' && sql[i + 1] === '*') {
          depth++;
          i += 2;
        } else if (sql[i] === '*' && sql[i + 1] === '/') {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
    } else {
      break;
    }
  }
  return i;
}

/** Signature of the underlying library call; see the `parseFn` seam on {@link parseSql}. */
export type PgParseFn = (sql: string) => Promise<ParseResult>;

/**
 * Parse SQL with the real PostgreSQL parser (libpg-query compiled to WASM).
 * Rejects with {@link SqlParseError} only for SQL syntax errors; any other
 * failure (e.g. WASM load or init errors) is rethrown unchanged.
 *
 * `parseFn` is a test seam for injecting a failing library call. Production
 * callers must not pass it.
 */
export async function parseSql(sql: string, parseFn: PgParseFn = parse): Promise<PgStatement[]> {
  // The library throws on empty input; whitespace/comment-only files yield no statements.
  if (skipTrivia(sql, 0) >= sql.length) return [];
  let result: ParseResult;
  try {
    result = await parseFn(sql);
  } catch (err) {
    if (hasSqlDetails(err)) throw new SqlParseError(err.message, { cause: err });
    throw err;
  }
  // Parser offsets are UTF-8 byte offsets. Statements arrive in ascending offset
  // order, so advance byte/char/line cursors forward only (single linear pass).
  const bytes = Buffer.from(sql, 'utf8');
  let byteCursor = 0;
  let charCursor = 0;
  let lineIdx = 0;
  let line = 1;
  const out: PgStatement[] = [];
  for (const raw of result.stmts ?? []) {
    if (!raw.stmt) continue;
    const byteOffset = Math.max(raw.stmt_location ?? 0, byteCursor);
    charCursor += bytes.toString('utf8', byteCursor, byteOffset).length;
    byteCursor = byteOffset;
    // stmt_location includes any leading whitespace/comments; skip to the real start.
    const start = skipTrivia(sql, charCursor);
    for (let i = sql.indexOf('\n', lineIdx); i !== -1 && i < start; i = sql.indexOf('\n', i + 1))
      line++;
    lineIdx = Math.max(lineIdx, start);
    out.push({ node: raw.stmt as Record<string, unknown>, line });
  }
  return out;
}
