// ESLint for the TypeScript and JavaScript side of the workspace. Rust is
// checked by cargo fmt and clippy; formatting is Prettier's (see
// .prettierrc.json), so eslint-config-prettier comes last and turns off every
// rule the two could disagree on.

import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import reactHooks from 'eslint-plugin-react-hooks';
import reactRefresh from 'eslint-plugin-react-refresh';
import { defineConfig, globalIgnores } from 'eslint/config';
import globals from 'globals';
import tseslint from 'typescript-eslint';

export default defineConfig(
  // The same paths .prettierignore skips (generated, vendored, evidence and
  // design records); ESLint also skips node_modules on its own.
  globalIgnores([
    '**/dist/',
    'target/',
    'vendor/',
    'crates/',
    'contracts/out/',
    'contracts/cache/',
    'contracts/artifacts/',
    'runs/',
    '.superpowers/',
    '.airlock/',
    '.vercel/',
    'docs/superpowers/',
    'apps/web/test-results/',
  ]),

  js.configs.recommended,
  tseslint.configs.recommended,

  {
    rules: {
      // Unused names are errors, except the deliberate ones: an `_` prefix, and
      // siblings of a rest element (`const { a, ...rest } = o` drops `a`).
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrors: 'none', ignoreRestSiblings: true }],
    },
  },

  // Everything outside the page runs on Node: the CLI and libraries, their
  // tests, the programs run inside the box and containers, the scripts in
  // scripts/, examples/ and contracts/, and the build and test configs.
  {
    files: ['**/*.{js,mjs,cjs,ts}'],
    ignores: ['apps/web/src/**'],
    languageOptions: { globals: { ...globals.node } },
  },

  // The page: browser code with React.
  {
    files: ['apps/web/src/**/*.{ts,tsx}'],
    languageOptions: { globals: { ...globals.browser } },
    extends: [reactHooks.configs.flat['recommended-latest'], reactRefresh.configs.vite],
  },

  {
    files: ['**/*.test.{ts,tsx}'],
    rules: {
      // Off in tests only: their helpers edit copies of committed run files, JSON of any shape.
      '@typescript-eslint/no-explicit-any': 'off',
    },
  },

  prettier,
);
