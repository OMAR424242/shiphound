// Tracks SQL functions, and who may call them, while migrations are replayed.
/* eslint-disable @typescript-eslint/no-explicit-any */
import type { ApiRole, FunctionInfo, Location } from '../core/types.js';
import {
  apiRoles,
  calledFunctions,
  codeOf,
  defaultPrivilegeSchemas,
  identifiesCaller,
  keyOf,
  nameParts,
  splitName,
  walk,
} from './ast.js';

interface Tracked extends FunctionInfo {
  takesSecret: boolean;
  calls: Set<string>;
}

const TRIGGER_TYPES = new Set(['trigger', 'event_trigger']);
const WRITES =
  /\b(?:insert\s+into|delete\s+from|truncate|merge\s+into|update\s+(?:only\s+)?[\w."%]+(?:\s+(?:as\s+)?\w+)?\s+set)\b/i;
const READS = /\b(?:from|join)\s+(?:only\s+)?["a-z_%]/i;
/** Parameters that carry a secret, so knowing the value is what grants access. */
const SECRET_PARAM = /token|secret|password|api_?key/i;
// the lookbehind gives each word one starting point, which keeps matching linear
const CALL = /(?<!\w)((?:"?\w+"?\s*\.\s*)?"?\w+"?)\s*\(/g;

function typeName(type: any): string {
  return (nameParts(type?.names).at(-1) ?? '') + (type?.arrayBounds ? '[]' : '');
}

const option = (options: any[] | undefined, name: string): any =>
  options?.find((o) => o?.DefElem?.defname === name)?.DefElem.arg;

/** Which tables the body touches and what it calls; from the tree when there is one. */
function describeBody(body: any): Pick<Tracked, 'calls' | 'access'> {
  if (body.sql_body) {
    let access: FunctionInfo['access'] = 'none';
    walk(body.sql_body, (type) => {
      if (/^(?:Insert|Update|Delete|Merge)Stmt$/.test(type)) access = 'write';
      else if (type === 'RangeVar' && access === 'none') access = 'read';
    });
    return { access, calls: calledFunctions(body.sql_body) };
  }
  const code = codeOf(body.options);
  const calls = [...code.matchAll(CALL)].map((m) => m[1]!.replace(/["\s]/g, '').toLowerCase());
  return {
    access: WRITES.test(code) ? 'write' : READS.test(code) ? 'read' : 'none',
    calls: new Set(calls),
  };
}

export class FunctionCatalog {
  private readonly byKey = new Map<string, Tracked[]>();
  private readonly defaults: { schema: string | undefined; role: ApiRole; revoke: boolean }[] = [];

  create(body: any, at: Location): void {
    const { schema, name } = splitName(nameParts(body.funcname));
    const params: any[] = (body.parameters ?? [])
      .map((p: any) => p?.FunctionParameter)
      .filter((p: any) => p?.mode !== 'FUNC_PARAM_OUT' && p?.mode !== 'FUNC_PARAM_TABLE');
    const args = params.map((p) => typeName(p.argType));
    const returns = typeName(body.returnType);
    const next = {
      schema,
      name,
      args,
      at,
      securityDefiner: option(body.options, 'security')?.Boolean?.boolval === true,
      returns: TRIGGER_TYPES.has(returns) ? 'trigger' : returns === 'bool' ? 'boolean' : 'other',
      takesSecret: params.some((p) => SECRET_PARAM.test(p.name ?? '')),
      checksCaller: false, // resolved in list(), once every helper is known
      ...describeBody(body),
    } as const;
    const siblings = this.byKey.get(keyOf(schema, name)) ?? [];
    const existing = siblings.find((f) => f.args.join() === args.join());
    if (existing) {
      Object.assign(existing, next); // CREATE OR REPLACE keeps the grants
      return;
    }
    this.byKey.set(keyOf(schema, name), [
      ...siblings,
      {
        ...next,
        execute: {
          public: this.initial('public', schema),
          anon: this.initial('anon', schema),
          authenticated: this.initial('authenticated', schema),
        },
      },
    ]);
  }

  /** A new function is callable by PUBLIC; older projects also grant the API roles directly. */
  private initial(role: ApiRole, schema: string): FunctionInfo['execute'][ApiRole] {
    const last = this.defaults.findLast(
      // a per-schema revoke cannot undo PostgreSQL's built-in grant to PUBLIC
      (d) =>
        d.role === role && (d.schema === undefined || (role !== 'public' && d.schema === schema)),
    );
    if (last) return last.revoke ? 'revoked' : 'granted';
    return role === 'public' ? 'granted' : 'default';
  }

  alterDefaults(body: any): void {
    const action = body.action;
    for (const role of apiRoles(action.grantees)) {
      for (const schema of defaultPrivilegeSchemas(body.options)) {
        this.defaults.push({ schema, role, revoke: !action.is_grant });
      }
    }
  }

  grant(body: any): void {
    const objects: any[] = body.objects ?? [];
    let targets: Tracked[];
    if (body.targtype === 'ACL_TARGET_ALL_IN_SCHEMA') {
      const schemas = new Set(nameParts(objects));
      targets = [...this.byKey.values()].flat().filter((f) => schemas.has(f.schema));
    } else {
      targets = objects.flatMap((o) => this.find(o?.ObjectWithArgs));
    }
    for (const f of targets) {
      for (const role of apiRoles(body.grantees)) {
        f.execute[role] = body.is_grant ? 'granted' : 'revoked';
      }
    }
  }

  alter(body: any): void {
    const security = body.actions?.find((a: any) => a?.DefElem?.defname === 'security');
    if (!security) return;
    for (const f of this.find(body.func)) {
      f.securityDefiner = security.DefElem.arg?.Boolean?.boolval === true;
    }
  }

  drop(objects: any[] | undefined): void {
    for (const f of (objects ?? []).flatMap((o) => this.find(o?.ObjectWithArgs))) this.remove(f);
  }

  move(object: any, to: { schema?: string; name?: string }): void {
    for (const f of this.find(object?.ObjectWithArgs)) {
      this.remove(f);
      Object.assign(f, to);
      const key = keyOf(f.schema, f.name);
      this.byKey.set(key, [...(this.byKey.get(key) ?? []), f]);
    }
  }

  private remove(f: Tracked): void {
    const key = keyOf(f.schema, f.name);
    this.byKey.set(
      key,
      (this.byKey.get(key) ?? []).filter((other) => other !== f),
    );
  }

  /** The overloads a statement names; without an argument list, all of them. */
  private find(object: any): Tracked[] {
    const { schema, name } = splitName(nameParts(object?.objname));
    const candidates = this.byKey.get(keyOf(schema, name)) ?? [];
    if (object?.args_unspecified) return candidates;
    const args = (object?.objargs ?? []).map((a: any) => typeName(a?.TypeName)).join();
    return candidates.filter((f) => f.args.join() === args);
  }

  /** Every function that looks at who is calling, itself or through a function it calls. */
  private callerAware(): Set<string> {
    const callersOf = new Map<string, string[]>();
    const aware = new Set<string>();
    for (const [key, overloads] of this.byKey) {
      for (const { calls } of overloads) {
        if (identifiesCaller(calls)) aware.add(key);
        for (const call of calls) {
          const { schema, name } = splitName(call.split('.'));
          const callee = keyOf(schema, name);
          const callers = callersOf.get(callee);
          if (callers) callers.push(key);
          else callersOf.set(callee, [key]);
        }
      }
    }
    for (const key of aware) {
      for (const caller of callersOf.get(key) ?? []) aware.add(caller); // a Set visits additions
    }
    return aware;
  }

  /** Returns a test for whether any of these calls leads to a check of who is calling. */
  callerCheck(): (calls: ReadonlySet<string>) => boolean {
    const aware = this.callerAware();
    return (calls) =>
      identifiesCaller(calls) ||
      [...calls].some((call) => {
        const { schema, name } = splitName(call.split('.'));
        return aware.has(keyOf(schema, name));
      });
  }

  list(): FunctionInfo[] {
    const checksCaller = this.callerCheck();
    return [...this.byKey.values()].flat().map(({ calls, takesSecret, ...info }) => ({
      ...info,
      checksCaller: takesSecret || checksCaller(calls),
    }));
  }
}
