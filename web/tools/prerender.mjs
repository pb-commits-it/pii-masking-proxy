import { createHash } from 'node:crypto';
import {
  existsSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const rootDir = fileURLToPath(new URL('../..', import.meta.url));
const distDir = resolve(rootDir, 'dist');
const ssrDir = resolve(rootDir, '.build/ssr');

function sha256File(absPath) {
  return createHash('sha256').update(readFileSync(absPath)).digest('hex');
}

function makeDistFetch(baseDir) {
  return async (url) => {
    const cleanRel = String(url).replace(/^\.\//, '').replace(/^\//, '');
    const target = resolve(baseDir, cleanRel);
    if (!target.startsWith(baseDir) || !existsSync(target)) {
      return new Response('Not found', { status: 404 });
    }
    return new Response(readFileSync(target), { status: 200 });
  };
}

async function run() {
  const pins = {
    datasetSha256: sha256File(resolve(distDir, 'data/workbench-dataset.v1.json')),
    latestSha256: sha256File(resolve(distDir, 'bundles/latest.json')),
  };

  const mod = await import(pathToFileURL(resolve(ssrDir, 'prerender-entry.js')).href);
  const loaded = await mod.loadWorkbench({
    fetchFn: makeDistFetch(distDir),
    subtleImpl: globalThis.crypto.subtle,
    pins,
    probeLiveApi: false,
  });
  if (loaded.integrityError || !loaded.dataset) {
    throw new Error(`SSR dataset verification failed: ${loaded.integrityError}`);
  }

  const assetsDir = resolve(distDir, 'assets');
  const assetFonts = existsSync(assetsDir)
    ? readdirSync(assetsDir)
        .filter((f) => f.endsWith('.woff2') && !f.includes('italic'))
        .sort()
    : [];
  const preloadTags = assetFonts
    .map(
      (f) =>
        `<link rel="preload" href="./assets/${f}" as="font" type="font/woff2" crossorigin />`,
    )
    .join('\n    ');

  const screens = mod.renderAllScreens(loaded.dataset);
  for (const [file, markup] of Object.entries(screens)) {
    const htmlPath = resolve(distDir, file);
    const tpl = readFileSync(htmlPath, 'utf8').replace(
      '</head>',
      () => `    ${preloadTags}\n  </head>`,
    );
    writeFileSync(
      htmlPath,
      mod.injectPrerenderedMarkup(tpl, markup, pins),
      'utf8',
    );
  }
  rmSync(resolve(rootDir, '.build'), { recursive: true, force: true });
}

run().catch((err) => {
  process.stderr.write(`${String(err?.stack ?? err)}\n`);
  process.exit(1);
});
