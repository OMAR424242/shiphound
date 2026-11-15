export interface RegistryRequest {
  url: string;
  method: 'GET' | 'HEAD';
}

/** `@scope/name` becomes `@scope%2Fname`: the `@` stays literal, every part is percent-encoded. */
function npmPath(name: string): string {
  if (name.startsWith('@'))
    return `@${name.slice(1).split('/').map(encodeURIComponent).join('%2F')}`;
  return encodeURIComponent(name);
}

/** The abbreviated packument has no `time`, so the age rule needs the full document (GET). */
export function npmRequest(base: string, name: string, needCreatedAt: boolean): RegistryRequest {
  return { url: `${base}/${npmPath(name)}`, method: needCreatedAt ? 'GET' : 'HEAD' };
}

/** `time.created`, or null when the body is not JSON or the field is missing or malformed. */
export function npmCreatedAt(body: string): Date | null {
  try {
    const doc: unknown = JSON.parse(body);
    if (typeof doc !== 'object' || doc === null) return null;
    const time = (doc as { time?: unknown }).time;
    if (typeof time !== 'object' || time === null) return null;
    const created = (time as { created?: unknown }).created;
    if (typeof created !== 'string') return null;
    const d = new Date(created);
    return Number.isNaN(d.getTime()) ? null : d;
  } catch {
    return null;
  }
}
