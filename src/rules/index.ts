import type { Rule } from '../core/types.js';
import { rlsDisabled } from './supabase/rls-disabled.js';

export const allRules: Rule[] = [rlsDisabled];
