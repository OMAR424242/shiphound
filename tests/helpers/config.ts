import { DEFAULT_SERVER_GLOBS, type Config } from '../../src/core/config.js';

/** The default config (as `loadConfig` returns with no file), with optional overrides. */
export function testConfig(overrides: Partial<Config> = {}): Config {
  return {
    failOn: 'high',
    minPackageAgeDays: 14,
    exposedSchemas: ['public'],
    ignore: [],
    clientGlobs: [],
    serverGlobs: [...DEFAULT_SERVER_GLOBS],
    allowPackages: [],
    rules: {},
    ...overrides,
  };
}
