import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist/', 'coverage/', 'dist-smoke/', 'node_modules/', '.superpowers/'] },
  ...tseslint.configs.recommended,
);
