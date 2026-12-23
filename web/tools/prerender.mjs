import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = fileURLToPath(new URL('../..', import.meta.url));
if (!existsSync(resolve(rootDir, 'dist/overview.html'))) {
  throw new Error('Expected dist/overview.html after vite build');
}
