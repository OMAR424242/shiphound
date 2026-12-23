// Helpers for reading PostgreSQL parse trees. Nodes are plain JSON keyed by node type.
/* eslint-disable @typescript-eslint/no-explicit-any */
import type { ApiRole } from '../core/types.js';

export const DEFAULT_SCHEMA = 'public';

export interface RangeVarLike {
  schemaname?: string;
  relname?: string;
}

export const keyOf = (schema: string, name: string): string => `${schema}.${name}`;

/** Splits a possibly schema-qualified name. */
export function splitName(parts: string[]): { schema: string; name: string } {
  return { schema: parts.at(-2) ?? DEFAULT_SCHEMA, name: parts.at(-1) ?? '' };
}

/** The strings of a name list such as `[{ String: { sval } }, ...]`. */
export const nameParts = (names: any[] | undefined): string[] =>
  (names ?? []).map((n) => String(n?.String?.sval));

/** Calls `visit` for every typed node in the tree, parents first. */
export function walk(node: any, visit: (type: string, body: any) => void): void {
  if (Array.isArray(node)) {
    for (const item of node) walk(item, visit);
  } else if (node !== null && typeof node === 'object') {
    for (const [key, value] of Object.entries(node)) {
      if (/^[A-Z]/.test(key)) visit(key, value);
      walk(value, visit);
    }
  }
}

/** Every function called in the tree, as lowercase `schema.name` or `name`. */
export function calledFunctions(node: any): Set<string> {
  const out = new Set<string>();
  walk(node, (type, body) => {
    if (type === 'FuncCall') out.add(nameParts(body.funcname).join('.').toLowerCase());
  });
  return out;
}

/** The API roles among GRANT/REVOKE grantees; PUBLIC is its own role type in the AST. */
export function apiRoles(grantees: any[] | undefined): ApiRole[] {
  const out: ApiRole[] = [];
  for (const g of grantees ?? []) {
    const r = g?.RoleSpec;
    if (r?.roletype === 'ROLESPEC_PUBLIC') out.push('public');
    else if (r?.rolename === 'anon' || r?.rolename === 'authenticated') out.push(r.rolename);
  }
  return out;
}

/** The schemas of ALTER DEFAULT PRIVILEGES; `[undefined]` means every schema. */
export function defaultPrivilegeSchemas(options: any[] | undefined): (string | undefined)[] {
  const option = (options ?? []).find((o) => o?.DefElem?.defname === 'schemas');
  return option ? nameParts(option.DefElem.arg?.List?.items) : [undefined];
}

const withoutComments = (sql: string): string =>
  sql.replace(/--[^\n]*/g, ' ').replace(/\/\*[\s\S]*?(?:\*\/|$)/g, ' ');

/** The body text of a `$$ ... $$` function or DO block, without comments. */
export function codeOf(options: any[] | undefined): string {
  const arg = options?.find((o) => o?.DefElem?.defname === 'as')?.DefElem.arg;
  return withoutComments(arg?.String?.sval ?? arg?.List?.items?.[0]?.String?.sval ?? '');
}

/** Functions that tell a query who is calling it. */
const CALLER = /^(?:auth\.(?:uid|jwt|role|email)|(?:pg_catalog\.)?current_setting)$/;

export const identifiesCaller = (calls: Iterable<string>): boolean =>
  [...calls].some((c) => CALLER.test(c));
