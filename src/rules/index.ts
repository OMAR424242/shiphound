import type { Rule } from '../core/types.js';
import { depsNotFound } from './deps/not-found.js';
import { depsRecentlyPublished } from './deps/recently-published.js';
import { permissivePolicy } from './supabase/permissive-policy.js';
import { publicBucket } from './supabase/public-bucket.js';
import { rlsDisabled } from './supabase/rls-disabled.js';
import { serviceRoleInClient } from './supabase/service-role-in-client.js';
import { serviceRoleInCode } from './supabase/service-role-in-code.js';
import { serviceRoleInEnv } from './supabase/service-role-in-env.js';

export const allRules: Rule[] = [
  rlsDisabled,
  permissivePolicy,
  publicBucket,
  serviceRoleInCode,
  serviceRoleInClient,
  serviceRoleInEnv,
  depsNotFound,
  depsRecentlyPublished,
];
