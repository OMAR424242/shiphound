import type { Rule } from '../core/types.js';
import { permissivePolicy } from './supabase/permissive-policy.js';
import { publicBucket } from './supabase/public-bucket.js';
import { rlsDisabled } from './supabase/rls-disabled.js';

export const allRules: Rule[] = [rlsDisabled, permissivePolicy, publicBucket];
