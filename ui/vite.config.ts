// Builds the report UI as one classic script and one stylesheet (D-049): `dist/app.js` and
// `dist/app.css`. A classic (IIFE) script, not a module, because report pages must work from
// file:// (spec 12 §6), where browsers refuse module scripts. The reporter content-hashes the
// names when it writes them next to the reports (spec 12 §4).
import { resolve } from 'node:path';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [svelte()],
  // Libraries check process.env.NODE_ENV, which only Node.js has.
  define: { 'process.env.NODE_ENV': JSON.stringify('production') },
  build: {
    // cargo xtask ui --check builds into a scratch folder and compares it with dist/.
    outDir: process.env.DRIVEBY_UI_OUT ?? 'dist',
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
    reportCompressedSize: false,
    lib: {
      entry: resolve(import.meta.dirname, 'src/main.ts'),
      formats: ['iife'],
      name: 'DriveByReport',
      fileName: () => 'app.js',
      cssFileName: 'app',
    },
  },
  test: {
    include: ['src/**/*.test.ts'],
    environment: 'node',
  },
});
