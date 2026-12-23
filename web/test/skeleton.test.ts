import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { renderScreenTitle } from '../src/prerender-entry.tsx';

const rootDir = fileURLToPath(new URL('../..', import.meta.url));

describe('vendored design & skeleton', () => {
  it('verifies @field-kit/design VENDORED.json digests', () => {
    const vendored = JSON.parse(
      readFileSync(
        resolve(rootDir, 'web/vendor/field-kit-design/VENDORED.json'),
        'utf8',
      ),
    ) as {
      commit: string;
      entries: Array<{ path: string; sha256: string }>;
    };
    expect(vendored.commit).toBe('a801186ea01253c7c939ae8b43dfba0ba7b5b558');
    for (const entry of vendored.entries) {
      const bytes = readFileSync(resolve(rootDir, entry.path));
      const actual = createHash('sha256').update(bytes).digest('hex');
      expect(actual).toBe(entry.sha256);
    }
    expect(renderScreenTitle('overview')).toContain('Weatherglass Mutual');
  });
});
