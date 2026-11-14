import { fingerprint } from '../core/fingerprint.js';
import type { Finding, SchemaState, ScannedFile, TableInfo } from '../core/types.js';
import { parseSql, SqlParseError } from './pg.js';
import type { PgStatement } from './pg.js';

const DEFAULT_SCHEMA = 'public';

/** Mutable replay state shared by all statement handlers. */
interface ReplayContext {
  state: SchemaState;
  file: string;
  line: number;
}

/* eslint-disable @typescript-eslint/no-explicit-any */
type Handler = (body: any, ctx: ReplayContext) => void;

interface RangeVarLike {
  schemaname?: string;
  relname?: string;
}

const keyOf = (schema: string, name: string): string => `${schema}.${name}`;

function lookup(rel: RangeVarLike, ctx: ReplayContext): TableInfo | undefined {
  return ctx.state.tables.get(keyOf(rel.schemaname ?? DEFAULT_SCHEMA, rel.relname ?? ''));
}

function rekey(ctx: ReplayContext, table: TableInfo, schema: string, name: string): void {
  ctx.state.tables.delete(keyOf(table.schema, table.name));
  table.schema = schema;
  table.name = name;
  ctx.state.tables.set(keyOf(schema, name), table);
}

function registerTable(
  rel: (RangeVarLike & { relpersistence?: string }) | undefined,
  ctx: ReplayContext,
): void {
  if (!rel?.relname || rel.relpersistence === 't') return;
  const schema = rel.schemaname ?? DEFAULT_SCHEMA;
  const key = keyOf(schema, rel.relname);
  if (ctx.state.tables.has(key)) return;
  ctx.state.tables.set(key, {
    schema,
    name: rel.relname,
    rlsEnabled: false,
    at: { file: ctx.file, line: ctx.line },
    grantedTo: new Set(),
    defaultsRevoked: false,
  });
}

const onCreateStmt: Handler = (body, ctx) => registerTable(body.relation, ctx);

const onCreateTableAsStmt: Handler = (body, ctx) => {
  if (body.objtype !== 'OBJECT_TABLE') return;
  registerTable(body.into?.rel, ctx);
};

const onAlterTableStmt: Handler = (body, ctx) => {
  if (body.objtype !== 'OBJECT_TABLE' || !body.relation) return;
  const table = lookup(body.relation, ctx);
  if (!table) return;
  for (const cmd of body.cmds ?? []) {
    const subtype = cmd?.AlterTableCmd?.subtype;
    if (subtype === 'AT_EnableRowSecurity') table.rlsEnabled = true;
    else if (subtype === 'AT_DisableRowSecurity') table.rlsEnabled = false;
  }
};

const onDropStmt: Handler = (body, ctx) => {
  if (body.removeType !== 'OBJECT_TABLE') return;
  for (const obj of body.objects ?? []) {
    const parts: string[] = (obj?.List?.items ?? []).map((i: any) => i?.String?.sval);
    const name = parts[parts.length - 1];
    if (!name) continue;
    ctx.state.tables.delete(
      keyOf(parts.length >= 2 ? (parts[parts.length - 2] ?? DEFAULT_SCHEMA) : DEFAULT_SCHEMA, name),
    );
  }
};

const onRenameStmt: Handler = (body, ctx) => {
  if (body.renameType !== 'OBJECT_TABLE' || !body.relation || !body.newname) return;
  const table = lookup(body.relation, ctx);
  if (table) rekey(ctx, table, table.schema, body.newname);
};

const onAlterObjectSchemaStmt: Handler = (body, ctx) => {
  if (body.objectType !== 'OBJECT_TABLE' || !body.relation || !body.newschema) return;
  const table = lookup(body.relation, ctx);
  if (table) rekey(ctx, table, body.newschema, table.name);
};

/** One handler per statement node type; later tasks register more. */
const handlers: Record<string, Handler> = {
  CreateStmt: onCreateStmt,
  CreateTableAsStmt: onCreateTableAsStmt,
  AlterTableStmt: onAlterTableStmt,
  DropStmt: onDropStmt,
  RenameStmt: onRenameStmt,
  AlterObjectSchemaStmt: onAlterObjectSchemaStmt,
};

function dispatch(stmt: PgStatement, ctx: ReplayContext): void {
  const type = Object.keys(stmt.node)[0];
  if (type === undefined) return;
  const handler = handlers[type];
  if (!handler) return;
  ctx.line = stmt.line;
  handler(stmt.node[type], ctx);
}

const byPath = (a: ScannedFile, b: ScannedFile): number =>
  a.path < b.path ? -1 : a.path > b.path ? 1 : 0;

export async function extractSchema(
  files: ScannedFile[],
): Promise<{ schema: SchemaState; diagnostics: Finding[] }> {
  const state: SchemaState = { tables: new Map(), policies: [], buckets: [] };
  const diagnostics: Finding[] = [];
  const sqlFiles = files.filter((f) => f.kind === 'sql').sort(byPath);

  for (const file of sqlFiles) {
    let statements: PgStatement[];
    try {
      statements = await parseSql(file.text);
    } catch (err) {
      if (!(err instanceof SqlParseError)) throw err;
      diagnostics.push({
        ruleId: 'parse-error',
        severity: 'medium',
        diagnostic: true,
        file: file.path,
        line: 1,
        message: 'could not parse SQL; file skipped',
        fingerprint: fingerprint('parse-error', file.path, 'sql'),
      });
      continue;
    }
    const ctx: ReplayContext = { state, file: file.path, line: 1 };
    for (const stmt of statements) dispatch(stmt, ctx);
  }
  return { schema: state, diagnostics };
}
