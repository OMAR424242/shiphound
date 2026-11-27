import type { Rule } from '../src/core/types.js';

export const START: string;
export const END: string;
export function renderRuleTable(rules: readonly Rule[]): string;
export function extractRuleTable(readme: string): string | null;
export function spliceRuleTable(readme: string, table: string): string;
