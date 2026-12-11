/** Quotes a SQL identifier only when it is not a plain lowercase name. */
export function ident(s: string): string {
  return /^[a-z_][a-z0-9_]*$/.test(s) ? s : `"${s.replaceAll('"', '""')}"`;
}
