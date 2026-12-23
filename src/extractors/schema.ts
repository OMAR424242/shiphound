import { fingerprint } from '../core/fingerprint.js';
import type {
  ApiRole,
  BucketInfo,
  Finding,
  PolicyInfo,
  SchemaState,
  ScannedFile,
  TableInfo,
} from '../core/types.js';
import { parseSql, SqlParseError } from './pg.js';
import type { PgStatement } from './pg.js';

const DEFAULT_SCHEMA = 'public';
const TABLE_PRIVILEGES = [
  'select',
  'insert',
  'update',
  'delete',
  'truncate',
  'references',
  'trigger',
];

/** Internal per-table grant bookkeeping (R36/R37); never exposed in public types. */
interface TableAcl {
  defaultsAtCreate: boolean;
  grants: Map<ApiRole, Set<string>>;
  revoked: Map<ApiRole, Set<string>>; // privileges revoked since the role's last grant
}

/** An `ALTER DEFAULT PRIVILEGES ... ON TABLES` grant or revoke; `schema` undefined = all. */
interface DefaultsEvent {
  schema: string | undefined;
  role: ApiRole;
  revoke: boolean;
}

/** Mutable replay state shared by all statement handlers. */
interface ReplayContext {
  state: SchemaState;
  file: string;
  line: number;
  acl: WeakMap<TableInfo, TableAcl>;
  defaults: DefaultsEvent[];
  /** Live policies by policyKey, in creation order; copied to state.policies after replay. */
  policies: Map<string, PolicyInfo>;
  /** Index into state.buckets by bucket id. */
  bucketsById: Map<string, BucketInfo>;
  /** Body of each event-trigger function that enables RLS, by qualified name. */
  autoRlsFunctions: Map<string, string>;
  /** Live event triggers running such a function: trigger name to function body. */
  autoRlsTriggers: Map<string, string>;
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

const policyKey = (p: Pick<PolicyInfo, 'schema' | 'table' | 'name'>): string =>
  `${p.schema}\0${p.table}\0${p.name}`;

function rekey(ctx: ReplayContext, table: TableInfo, schema: string, name: string): void {
  ctx.state.tables.delete(keyOf(table.schema, table.name));
  const policies = [...ctx.policies.values()];
  ctx.policies.clear();
  for (const p of policies) {
    if (p.schema === table.schema && p.table === table.name) {
      p.schema = schema;
      p.table = name;
    }
    ctx.policies.set(policyKey(p), p);
  }
  table.schema = schema;
  table.name = name;
  ctx.state.tables.set(keyOf(schema, name), table);
}

/** An event-trigger function that filters on schema_name only covers the schemas it names. */
const coversSchema = (body: string, schema: string): boolean =>
  !/\bschema_name\b/i.test(body) || body.includes(`'${schema}'`);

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
    rlsEnabled: [...ctx.autoRlsTriggers.values()].some((fn) => coversSchema(fn, schema)),
    at: { file: ctx.file, line: ctx.line },
    grantedTo: new Set(),
    defaultsRevoked: (['anon', 'authenticated'] as const).every(
      (role) =>
        ctx.defaults.findLast((e) => e.role === role && (e.schema ?? schema) === schema)?.revoke,
    ),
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
  if (body.removeType === 'OBJECT_EVENT_TRIGGER') {
    for (const obj of body.objects ?? []) ctx.autoRlsTriggers.delete(obj?.String?.sval);
    return;
  }
  const isPolicy = body.removeType === 'OBJECT_POLICY';
  if (body.removeType !== 'OBJECT_TABLE' && !isPolicy) return;
  for (const obj of body.objects ?? []) {
    const parts: string[] = (obj?.List?.items ?? []).map((i: any) => i?.String?.sval);
    const policy = isPolicy ? parts.pop() : undefined;
    const name = parts[parts.length - 1];
    if (!name || (isPolicy && !policy)) continue;
    const schema = parts.length >= 2 ? (parts[parts.length - 2] ?? DEFAULT_SCHEMA) : DEFAULT_SCHEMA;
    if (isPolicy) {
      ctx.policies.delete(policyKey({ schema, table: name, name: policy! }));
      continue;
    }
    ctx.state.tables.delete(keyOf(schema, name));
    for (const [key, p] of ctx.policies) {
      if (p.schema === schema && p.table === name) ctx.policies.delete(key);
    }
  }
};

const onRenameStmt: Handler = (body, ctx) => {
  if (body.renameType === 'OBJECT_POLICY') return renamePolicy(body, ctx);
  if (body.renameType !== 'OBJECT_TABLE' || !body.relation || !body.newname) return;
  const table = lookup(body.relation, ctx);
  if (table) rekey(ctx, table, table.schema, body.newname);
};

const onAlterObjectSchemaStmt: Handler = (body, ctx) => {
  if (body.objectType !== 'OBJECT_TABLE' || !body.relation || !body.newschema) return;
  const table = lookup(body.relation, ctx);
  if (table) rekey(ctx, table, body.newschema, table.name);
};

/** True only for the boolean constant `true`; the parser already strips parentheses. */
const isConstTrue = (expr: any): boolean => expr?.A_Const?.boolval?.boolval === true;

/** Policy role names; [] means PUBLIC. */
function policyRoles(roles: any[] | undefined): string[] {
  const specs: any[] = (roles ?? []).map((r: any) => r?.RoleSpec);
  return specs.some((r) => r?.roletype === 'ROLESPEC_PUBLIC')
    ? []
    : specs.map((r) => r?.rolename ?? String(r?.roletype).replace('ROLESPEC_', '').toLowerCase());
}

const policyKeyOf = (rel: RangeVarLike | undefined, name: string): string =>
  policyKey({ schema: rel?.schemaname ?? DEFAULT_SCHEMA, table: rel?.relname ?? '', name });

/** ALTER POLICY changes only the clauses it names; the command and permissiveness are fixed. */
const onAlterPolicyStmt: Handler = (body, ctx) => {
  const policy = ctx.policies.get(policyKeyOf(body.table, body.policy_name));
  if (!policy) return;
  if (body.roles) policy.roles = policyRoles(body.roles);
  if (body.qual) policy.usingTrue = isConstTrue(body.qual);
  if (body.with_check) policy.checkTrue = isConstTrue(body.with_check);
  policy.at = { file: ctx.file, line: ctx.line };
};

const renamePolicy: Handler = (body, ctx) => {
  const key = policyKeyOf(body.relation, body.subname);
  const policy = ctx.policies.get(key);
  if (!policy) return;
  ctx.policies.delete(key);
  policy.name = body.newname;
  ctx.policies.set(policyKey(policy), policy);
};

const nameParts = (names: any[] | undefined): string[] =>
  (names ?? []).map((n) => String(n?.String?.sval));

/** Qualified key of a possibly schema-qualified object name. */
const qualify = (parts: string[]): string =>
  keyOf(parts.length > 1 ? parts.at(-2)! : DEFAULT_SCHEMA, parts.at(-1) ?? '');

const withoutComments = (sql: string): string =>
  sql.replace(/--[^\n]*/g, ' ').replace(/\/\*[\s\S]*?\*\//g, ' ');

/** The body text of a `$$ ... $$` function or DO block, without comments. */
function codeOf(options: any[] | undefined): string {
  const arg = options?.find((o) => o?.DefElem?.defname === 'as')?.DefElem.arg;
  return withoutComments(arg?.String?.sval ?? arg?.List?.items?.[0]?.String?.sval ?? '');
}

const ENABLES_RLS = /\benable\s+row\s+level\s+security\b/i;

const onCreateFunctionStmt: Handler = (body, ctx) => {
  if (nameParts(body.returnType?.names).at(-1) !== 'event_trigger') return;
  const key = qualify(nameParts(body.funcname));
  const code = codeOf(body.options);
  if (ENABLES_RLS.test(code)) ctx.autoRlsFunctions.set(key, code);
  else ctx.autoRlsFunctions.delete(key);
};

function addEventTrigger(ctx: ReplayContext, name: string, event: string, fn: string[]): void {
  const code = ctx.autoRlsFunctions.get(qualify(fn));
  if (code !== undefined && event === 'ddl_command_end') ctx.autoRlsTriggers.set(name, code);
}

const onCreateEventTrigStmt: Handler = (body, ctx) =>
  addEventTrigger(ctx, body.trigname, body.eventname, nameParts(body.funcname));

const EVENT_TRIGGER_DDL =
  /\bcreate\s+event\s+trigger\s+("?\w+"?)\s+on\s+(\w+)\b[^;]*?\bexecute\s+(?:function|procedure)\s+([\w."]+)/gi;

/** Event triggers have no IF NOT EXISTS, so migrations usually create them in a DO block. */
const onDoStmt: Handler = (body, ctx) => {
  for (const [, name, event, fn] of codeOf(body.args).matchAll(EVENT_TRIGGER_DDL)) {
    const bare = (s: string): string => s.replaceAll('"', '');
    addEventTrigger(ctx, bare(name!), event!.toLowerCase(), bare(fn!).split('.'));
  }
};

const onCreatePolicyStmt: Handler = (body, ctx) => {
  const schema: string = body.table?.schemaname ?? DEFAULT_SCHEMA;
  const table: string | undefined = body.table?.relname;
  const name: string | undefined = body.policy_name;
  if (!table || !name) return;
  const roles = policyRoles(body.roles);
  const key = policyKey({ schema, table, name });
  ctx.policies.delete(key); // a re-created policy moves to the end, as on replay
  ctx.policies.set(key, {
    schema,
    table,
    name,
    command: body.cmd_name ?? 'all',
    roles,
    usingTrue: isConstTrue(body.qual),
    checkTrue: isConstTrue(body.with_check),
    // The AST omits `permissive` for AS RESTRICTIVE and sets it true otherwise.
    permissive: body.permissive === true,
    at: { file: ctx.file, line: ctx.line },
  });
};

/** The API roles among GRANT/REVOKE grantees; PUBLIC is its own role type in the AST. */
function apiRoles(grantees: any[] | undefined): ApiRole[] {
  const out: ApiRole[] = [];
  for (const g of grantees ?? []) {
    const r = g?.RoleSpec;
    if (r?.roletype === 'ROLESPEC_PUBLIC') out.push('public');
    else if (r?.rolename === 'anon' || r?.rolename === 'authenticated') out.push(r.rolename);
  }
  return out;
}

/** Privilege names; ALL (no list) expands to every table privilege. */
function privilegesOf(privs: any[] | undefined, isGrant: boolean): string[] {
  if (!privs) return TABLE_PRIVILEGES;
  return privs
    .map((p) => p?.AccessPriv)
    .filter((p) => isGrant || !p?.cols) // column-level REVOKE leaves table privileges alone
    .flatMap((p) => (p?.priv_name === 'all' ? TABLE_PRIVILEGES : [String(p?.priv_name)]));
}

function aclOf(ctx: ReplayContext, table: TableInfo): TableAcl {
  let acl = ctx.acl.get(table);
  if (!acl) {
    acl = { defaultsAtCreate: table.defaultsRevoked, grants: new Map(), revoked: new Map() };
    ctx.acl.set(table, acl);
  }
  return acl;
}

const addAll = (m: Map<ApiRole, Set<string>>, role: ApiRole, privs: string[]): void => {
  const set = m.get(role) ?? new Set();
  for (const p of privs) set.add(p);
  m.set(role, set);
};

function applyGrant(
  ctx: ReplayContext,
  t: TableInfo,
  roles: ApiRole[],
  privs: string[],
  grant: boolean,
) {
  const acl = aclOf(ctx, t);
  for (const role of roles) {
    if (grant) {
      addAll(acl.grants, role, privs);
      acl.revoked.delete(role);
    } else {
      for (const p of privs) acl.grants.get(role)?.delete(p);
      addAll(acl.revoked, role, privs);
    }
    if (acl.grants.get(role)?.size) t.grantedTo.add(role);
    else t.grantedTo.delete(role);
  }
  const allRevoked = (role: ApiRole): boolean =>
    TABLE_PRIVILEGES.every((p) => acl.revoked.get(role)?.has(p));
  t.defaultsRevoked = acl.defaultsAtCreate || (allRevoked('anon') && allRevoked('authenticated'));
}

const onGrantStmt: Handler = (body, ctx) => {
  if (body.objtype !== 'OBJECT_TABLE' || (!body.is_grant && body.grant_option)) return;
  const roles = apiRoles(body.grantees);
  if (roles.length === 0) return;
  const objects: any[] = body.objects ?? [];
  let tables: (TableInfo | undefined)[] = [];
  if (body.targtype === 'ACL_TARGET_ALL_IN_SCHEMA') {
    const schemas = new Set(objects.map((o) => o?.String?.sval));
    tables = [...ctx.state.tables.values()].filter((t) => schemas.has(t.schema));
  } else if (body.targtype === 'ACL_TARGET_OBJECT') {
    tables = objects.map((o) => (o?.RangeVar ? lookup(o.RangeVar, ctx) : undefined));
  }
  const privs = privilegesOf(body.privileges, body.is_grant === true);
  for (const t of tables) if (t) applyGrant(ctx, t, roles, privs, body.is_grant === true);
};

const onAlterDefaultPrivilegesStmt: Handler = (body, ctx) => {
  const action = body.action;
  if (action?.objtype !== 'OBJECT_TABLE' || (!action.is_grant && action.grant_option)) return;
  const schemaOpt = (body.options ?? []).find((o: any) => o?.DefElem?.defname === 'schemas');
  const schemas: (string | undefined)[] = schemaOpt
    ? (schemaOpt.DefElem.arg?.List?.items ?? []).map((i: any) => i?.String?.sval)
    : [undefined];
  for (const role of apiRoles(action.grantees)) {
    if (role === 'public') continue;
    for (const schema of schemas) ctx.defaults.push({ schema, role, revoke: !action.is_grant });
  }
};

const isBucketsTable = (rel: RangeVarLike | undefined): boolean =>
  rel?.schemaname === 'storage' && rel.relname === 'buckets';
const stringLiteral = (node: any): string | undefined => node?.A_Const?.sval?.sval;

/** `true`, `'true'`, `'t'` (any case) and the matching false values; else undefined. */
function boolLiteral(node: any): boolean | undefined {
  const c = node?.A_Const;
  if (c?.boolval) return c.boolval.boolval === true;
  const s = stringLiteral(node)?.toLowerCase();
  return s === 'true' || s === 't' ? true : s === 'false' || s === 'f' ? false : undefined;
}

function setBucket(ctx: ReplayContext, id: string, isPublic: boolean): void {
  const at = { file: ctx.file, line: ctx.line };
  const existing = ctx.bucketsById.get(id);
  if (existing) Object.assign(existing, { public: isPublic, at });
  else {
    const bucket = { id, public: isPublic, at };
    ctx.state.buckets.push(bucket);
    ctx.bucketsById.set(id, bucket);
  }
}

const onInsertStmt: Handler = (body, ctx) => {
  if (!isBucketsTable(body.relation) || !body.cols) return;
  const cols: (string | undefined)[] = body.cols.map((c: any) => c?.ResTarget?.name);
  const idIdx = cols.indexOf('id');
  const pubIdx = cols.indexOf('public');
  for (const row of body.selectStmt?.SelectStmt?.valuesLists ?? []) {
    const items: any[] = row?.List?.items ?? [];
    const isPublic = pubIdx < 0 ? false : boolLiteral(items[pubIdx]);
    if (isPublic === undefined) continue;
    setBucket(ctx, stringLiteral(items[idIdx]) ?? '(unknown)', isPublic);
  }
};

/** The literal from a bare `id = '<literal>'` (either side) WHERE clause. */
function whereId(where: any): string | undefined {
  const e = where?.A_Expr;
  if (e?.kind !== 'AEXPR_OP' || e.name?.[0]?.String?.sval !== '=') return undefined;
  const isId = (n: any): boolean => n?.ColumnRef?.fields?.at(-1)?.String?.sval === 'id';
  if (isId(e.lexpr)) return stringLiteral(e.rexpr);
  return isId(e.rexpr) ? stringLiteral(e.lexpr) : undefined;
}

const onUpdateStmt: Handler = (body, ctx) => {
  if (!isBucketsTable(body.relation)) return;
  const target = (body.targetList ?? []).find((t: any) => t?.ResTarget?.name === 'public');
  const isPublic = boolLiteral(target?.ResTarget?.val);
  if (isPublic === undefined) return;
  setBucket(ctx, whereId(body.whereClause) ?? '(unknown)', isPublic);
};

/** One handler per statement node type; later tasks register more. */
const handlers: Record<string, Handler> = {
  CreateStmt: onCreateStmt,
  CreateTableAsStmt: onCreateTableAsStmt,
  AlterTableStmt: onAlterTableStmt,
  DropStmt: onDropStmt,
  RenameStmt: onRenameStmt,
  AlterObjectSchemaStmt: onAlterObjectSchemaStmt,
  CreatePolicyStmt: onCreatePolicyStmt,
  AlterPolicyStmt: onAlterPolicyStmt,
  CreateFunctionStmt: onCreateFunctionStmt,
  CreateEventTrigStmt: onCreateEventTrigStmt,
  DoStmt: onDoStmt,
  GrantStmt: onGrantStmt,
  AlterDefaultPrivilegesStmt: onAlterDefaultPrivilegesStmt,
  InsertStmt: onInsertStmt,
  UpdateStmt: onUpdateStmt,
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

const PSQL_COMMAND = /^\\[a-z!?].*$/gim;

/** Parses SQL, retrying without psql meta-commands (`\\set`, `\\c`), which are not SQL. */
async function parseScript(sql: string): Promise<PgStatement[]> {
  try {
    return await parseSql(sql);
  } catch (err) {
    const plain = sql.replace(PSQL_COMMAND, ''); // newlines stay, so line numbers do too
    if (!(err instanceof SqlParseError) || plain === sql) throw err;
    return parseSql(plain);
  }
}

/** Drops statements inside a transaction that ends in ROLLBACK: they change nothing. */
function withoutRolledBack(statements: PgStatement[]): PgStatement[] {
  const kept: PgStatement[] = [];
  let open: PgStatement[] = [];
  for (const stmt of statements) {
    const kind: string | undefined = stmt.node['TransactionStmt']?.kind;
    if (kind === 'TRANS_STMT_ROLLBACK') open = [];
    else if (kind === 'TRANS_STMT_BEGIN' || kind === 'TRANS_STMT_COMMIT') {
      kept.push(...open);
      open = [];
    } else if (kind === undefined) open.push(stmt);
  }
  return [...kept, ...open];
}

/** Directories whose SQL sets up tests; it never describes the deployed schema. */
const TEST_DIR = /(?:^|\/)(?:tests?|__tests__|fixtures|__fixtures__)\//;

export async function extractSchema(
  files: ScannedFile[],
): Promise<{ schema: SchemaState; diagnostics: Finding[] }> {
  const state: SchemaState = { tables: new Map(), policies: [], buckets: [] };
  const diagnostics: Finding[] = [];
  const sqlFiles = files.filter((f) => f.kind === 'sql' && !TEST_DIR.test(f.path)).sort(byPath);
  const acl = new WeakMap<TableInfo, TableAcl>();
  const defaults: DefaultsEvent[] = [];
  const policies = new Map<string, PolicyInfo>();
  const bucketsById = new Map<string, BucketInfo>();
  const autoRlsFunctions = new Map<string, string>();
  const autoRlsTriggers = new Map<string, string>();

  for (const file of sqlFiles) {
    let statements: PgStatement[];
    try {
      statements = await parseScript(file.text);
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
    const ctx: ReplayContext = {
      state,
      file: file.path,
      line: 1,
      acl,
      defaults,
      policies,
      bucketsById,
      autoRlsFunctions,
      autoRlsTriggers,
    };
    for (const stmt of withoutRolledBack(statements)) dispatch(stmt, ctx);
  }
  state.policies = [...policies.values()];
  return { schema: state, diagnostics };
}
