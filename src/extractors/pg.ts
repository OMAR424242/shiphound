import { parse } from '@libpg-query/parser';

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

function lineAt(sql: string, index: number): number {
  let line = 1;
  for (let i = sql.indexOf('\n'); i !== -1 && i < index; i = sql.indexOf('\n', i + 1)) line++;
  return line;
}

/**
 * Parse SQL with the real PostgreSQL parser (libpg-query compiled to WASM).
 * Rejects with {@link SqlParseError} when the SQL is not valid PostgreSQL.
 */
export async function parseSql(sql: string): Promise<PgStatement[]> {
  let result;
  try {
    result = await parse(sql);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new SqlParseError(message, { cause: err });
  }
  // Parser offsets are UTF-8 byte offsets; convert them to string indices.
  const bytes = Buffer.from(sql, 'utf8');
  const out: PgStatement[] = [];
  for (const raw of result.stmts ?? []) {
    if (!raw.stmt) continue;
    const byteOffset = raw.stmt_location ?? 0;
    const charOffset = bytes.subarray(0, byteOffset).toString('utf8').length;
    // stmt_location includes any leading whitespace/comments; skip to the real start.
    const start = skipTrivia(sql, charOffset);
    out.push({ node: raw.stmt as Record<string, unknown>, line: lineAt(sql, start) });
  }
  return out;
}
