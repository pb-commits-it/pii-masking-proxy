import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const rootDir = fileURLToPath(new URL('.', import.meta.url));
const webDir = resolve(rootDir, 'web');

function sha256IfExists(relPath: string): string {
  const abs = resolve(rootDir, relPath);
  if (!existsSync(abs)) {
    return '';
  }
  return createHash('sha256').update(readFileSync(abs)).digest('hex');
}

const pinnedLatestSha256 = sha256IfExists('bundles/latest.json');
const pinnedWorkbenchDatasetSha256 = sha256IfExists(
  'web/public/data/workbench-dataset.v1.json',
);

export default defineConfig({
  root: webDir,
  base: process.env.VITE_BASE ?? './',
  define: {
    __PINNED_LATEST_SHA256__: JSON.stringify(pinnedLatestSha256),
    __PINNED_WORKBENCH_DATASET_SHA256__: JSON.stringify(
      pinnedWorkbenchDatasetSha256,
    ),
  },
  oxc: { jsx: { runtime: 'automatic', importSource: 'preact' } },
  build: {
    outDir: resolve(rootDir, 'dist'),
    emptyOutDir: true,
    target: 'es2022',
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    reportCompressedSize: true,
    rollupOptions: {
      input: {
        index: resolve(webDir, 'index.html'),
        overview: resolve(webDir, 'overview.html'),
        inspector: resolve(webDir, 'inspector.html'),
        auditLog: resolve(webDir, 'audit-log.html'),
        method: resolve(webDir, 'method.html'),
      },
    },
  },
  test: {
    root: rootDir,
    include: ['web/test/**/*.test.ts'],
    environment: 'node',
  },
});
