import type { PolicyInfo } from '../../core/types.js';
import { ident } from './sql-ident.js';

const API_ROLES = new Set(['anon', 'authenticated', 'public']);

/** True when a request through the API can fall under the policy. */
export const reachesApiRoles = (p: PolicyInfo): boolean =>
  p.roles.length === 0 || p.roles.some((r) => API_ROLES.has(r));

export const policyLabel = (p: PolicyInfo): string =>
  `Policy "${p.name.replaceAll('"', '""')}" on ${ident(p.schema)}.${ident(p.table)}`;
