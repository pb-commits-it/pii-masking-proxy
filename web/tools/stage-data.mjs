import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = fileURLToPath(new URL('../..', import.meta.url));
const pubDir = resolve(rootDir, 'web/public');
rmSync(pubDir, { recursive: true, force: true });
mkdirSync(resolve(pubDir, 'data'), { recursive: true });

cpSync(resolve(rootDir, 'bundles'), resolve(pubDir, 'bundles'), { recursive: true });
cpSync(
  resolve(rootDir, 'web/vendor/field-kit-design/svg/field-favicon.svg'),
  resolve(pubDir, 'favicon.svg'),
);

const corpusManifest = JSON.parse(
  readFileSync(resolve(rootDir, 'data/claims-pii-v1/manifest.json'), 'utf8'),
);
const benchmark = JSON.parse(
  readFileSync(
    resolve(rootDir, 'data/claims-pii-v1/benchmark-held-out.v1.json'),
    'utf8',
  ),
);
const walkthrough = JSON.parse(
  readFileSync(
    resolve(rootDir, 'data/claims-pii-v1/presets-walkthrough.v1.json'),
    'utf8',
  ),
);
const oodEval = JSON.parse(
  readFileSync(
    resolve(rootDir, 'data/eval/ood-eval-report.v1.json'),
    'utf8',
  ),
);

const dataset = {
  schema: 'claims.workbench-dataset.v1',
  corpus_manifest: corpusManifest,
  bundle: walkthrough.bundle,
  benchmark,
  ood_eval: oodEval,
  entity_classes: walkthrough.entity_classes,
  strata: walkthrough.strata,
  presets: walkthrough.presets,
  sample_audit: walkthrough.sample_audit,
};

writeFileSync(
  resolve(pubDir, 'data/workbench-dataset.v1.json'),
  `${JSON.stringify(dataset)}\n`,
  'utf8',
);
