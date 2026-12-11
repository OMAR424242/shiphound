const NPM_PART = /^[a-z0-9-~][a-z0-9-._~]*$/;
const PYPI_NAME = /^(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$/;

/** Publishable npm package name: 1-214 chars, lowercase URL-safe, optional `@scope/` prefix. */
export function isValidNpmName(name: string): boolean {
  if (name.length < 1 || name.length > 214) return false;
  let parts: string[];
  if (name.startsWith('@')) {
    parts = name.slice(1).split('/');
    if (parts.length !== 2) return false;
  } else {
    parts = [name];
  }
  return parts.every((p) => NPM_PART.test(p) && !p.includes('..'));
}

/** PEP 508 distribution name grammar (validate before PEP 503 normalization). */
export function isValidPypiName(name: string): boolean {
  return name.length <= 214 && PYPI_NAME.test(name);
}

/** PEP 503 normalization: lowercase, runs of `-_.` collapse to `-`. */
export function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}
