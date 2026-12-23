// What a policy's USING or WITH CHECK expression amounts to.
/* eslint-disable @typescript-eslint/no-explicit-any */
import type { PolicyInfo } from '../core/types.js';
import { nameParts, walk } from './ast.js';

/** True only for the boolean constant `true`; the parser already strips parentheses. */
const isConstTrue = (expr: any): boolean => expr?.A_Const?.boolval?.boolval === true;

/** Strips casts and the `(select f())` wrapper used to cache a call. */
function unwrap(expr: any): any {
  if (expr?.TypeCast) return unwrap(expr.TypeCast.arg);
  const select = expr?.SubLink?.subselect?.SelectStmt;
  const isPlainValue =
    expr?.SubLink?.subLinkType === 'EXPR_SUBLINK' &&
    select?.targetList?.length === 1 &&
    !select.fromClause &&
    !select.whereClause;
  return isPlainValue ? unwrap(select.targetList[0]?.ResTarget?.val) : expr;
}

const isCall = (expr: any, ...names: string[]): boolean =>
  names.includes(nameParts(unwrap(expr)?.FuncCall?.funcname).join('.'));

const constant = (expr: any): string | undefined => unwrap(expr)?.A_Const?.sval?.sval;

/** `auth.role()` or `auth.jwt() ->> 'role'`. */
function isRole(expr: any): boolean {
  if (isCall(expr, 'auth.role')) return true;
  const e = unwrap(expr)?.A_Expr;
  return (
    e?.name?.[0]?.String?.sval === '->>' &&
    isCall(e.lexpr, 'auth.jwt') &&
    constant(e.rexpr) === 'role'
  );
}

/** True when the expression holds for every row as long as the caller is signed in. */
function holdsForSignedIn(expr: any): boolean {
  if (isConstTrue(expr)) return true;
  if (expr?.BoolExpr) {
    const args: any[] = expr.BoolExpr.args ?? [];
    if (expr.BoolExpr.boolop === 'AND_EXPR') return args.every(holdsForSignedIn);
    return expr.BoolExpr.boolop === 'OR_EXPR' && args.some(holdsForSignedIn);
  }
  if (expr?.NullTest) {
    const { nulltesttype, arg } = expr.NullTest;
    return nulltesttype === 'IS_NOT_NULL' && isCall(arg, 'auth.uid', 'auth.jwt', 'auth.role');
  }
  const e = expr?.A_Expr;
  if (e?.kind !== 'AEXPR_OP' || e.name?.[0]?.String?.sval !== '=') return false;
  return (
    (isRole(e.lexpr) && constant(e.rexpr) === 'authenticated') ||
    (isRole(e.rexpr) && constant(e.lexpr) === 'authenticated')
  );
}

/** `'user_metadata'` as a JSON key, or as the first step of a `'{user_metadata,...}'` path. */
const METADATA_KEY = /^(?:user_metadata|\{\s*"?user_metadata"?\s*[,}].*)$/s;

function readsUserMetadata(expr: any): boolean {
  let found = false;
  walk(expr, (type, body) => {
    if (type === 'A_Const') found ||= METADATA_KEY.test(body?.sval?.sval ?? '');
    if (type === 'ColumnRef') found ||= nameParts(body.fields).at(-1) === 'raw_user_meta_data';
  });
  return found;
}

/** Records what `expr` amounts to in the policy's USING or WITH CHECK fields. */
export function describeExpression(
  policy: PolicyInfo,
  clause: 'using' | 'check',
  expr: unknown,
): void {
  const always = isConstTrue(expr);
  policy[`${clause}True`] = always;
  delete policy[`${clause}SignedInOnly`];
  delete policy[`${clause}UserMetadata`];
  if (!always && holdsForSignedIn(expr)) policy[`${clause}SignedInOnly`] = true;
  if (readsUserMetadata(expr)) policy[`${clause}UserMetadata`] = true;
}
