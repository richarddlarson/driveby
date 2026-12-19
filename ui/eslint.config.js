import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import svelte from 'eslint-plugin-svelte';
import globals from 'globals';
import ts from 'typescript-eslint';
import svelteConfig from './svelte.config.js';

// Spec 12 §6: everything a report shows from traffic data is text, never HTML or code.
const textOnly = 'Traffic data is text only: never HTML or code (spec 12 §6, D-039).';

export default defineConfig(
  { ignores: ['dist/', 'node_modules/'] },
  js.configs.recommended,
  ts.configs.strict,
  svelte.configs.recommended,
  { languageOptions: { globals: { ...globals.browser } } },
  {
    files: ['*.config.{js,ts}', 'scripts/**', 'e2e/**'],
    languageOptions: { globals: { ...globals.node } },
  },
  {
    files: ['**/*.svelte', '**/*.svelte.ts'],
    languageOptions: {
      parserOptions: { parser: ts.parser, extraFileExtensions: ['.svelte'], svelteConfig },
    },
  },
  {
    rules: {
      'svelte/no-at-html-tags': 'error',
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-restricted-properties': [
        'error',
        { property: 'innerHTML', message: textOnly },
        { property: 'outerHTML', message: textOnly },
        { property: 'insertAdjacentHTML', message: textOnly },
        { property: 'createContextualFragment', message: textOnly },
        { property: 'parseFromString', message: textOnly },
        { object: 'document', property: 'write', message: textOnly },
        { object: 'document', property: 'writeln', message: textOnly },
      ],
    },
  },
);
