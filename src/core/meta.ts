declare const __SHIPHOUND_VERSION__: string | undefined;

// Replaced at build time by esbuild `define` (from package.json); falls back for tests/dev.
export const VERSION: string =
  typeof __SHIPHOUND_VERSION__ === 'string' ? __SHIPHOUND_VERSION__ : '0.0.0-dev';

export const REPO_URL = 'https://github.com/OMAR424242/shiphound';
