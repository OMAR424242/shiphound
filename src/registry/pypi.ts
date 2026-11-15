import { normalizePypiName } from './names.js';
import type { RegistryRequest } from './npm.js';

export function pypiRequest(base: string, name: string): RegistryRequest {
  return { url: `${base}/pypi/${encodeURIComponent(normalizePypiName(name))}/json`, method: 'GET' };
}

/** Earliest `upload_time_iso_8601` across all release files; null when absent or unparseable. */
export function pypiCreatedAt(body: string): Date | null {
  try {
    const doc: unknown = JSON.parse(body);
    if (typeof doc !== 'object' || doc === null) return null;
    const releases = (doc as { releases?: unknown }).releases;
    if (typeof releases !== 'object' || releases === null) return null;
    let earliest: number | null = null;
    for (const files of Object.values(releases)) {
      if (!Array.isArray(files)) continue;
      for (const f of files as unknown[]) {
        if (typeof f !== 'object' || f === null) continue;
        const t = (f as { upload_time_iso_8601?: unknown }).upload_time_iso_8601;
        if (typeof t !== 'string') continue;
        const ms = new Date(t).getTime();
        if (!Number.isNaN(ms) && (earliest === null || ms < earliest)) earliest = ms;
      }
    }
    return earliest === null ? null : new Date(earliest);
  } catch {
    return null;
  }
}
