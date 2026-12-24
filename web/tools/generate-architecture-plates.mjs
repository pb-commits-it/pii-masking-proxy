import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const DOCS_DIR = resolve(REPO_ROOT, 'docs');

function measureTreeBytes(dir) {
  let total = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = resolve(dir, entry.name);
    if (entry.isDirectory()) {
      total += measureTreeBytes(full);
    } else if (entry.isFile()) {
      total += statSync(full).size;
    }
  }
  return total;
}

function formatInt(n) {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

const BUNDLES_BYTES = measureTreeBytes(resolve(REPO_ROOT, 'bundles'));
const BUNDLES_SIZE_LABEL = `${formatInt(BUNDLES_BYTES)} B (${(BUNDLES_BYTES / 1024).toFixed(1)} KiB)`;

function woff2DataUri(relPath) {
  const buf = readFileSync(resolve(REPO_ROOT, relPath));
  return `data:font/woff2;base64,${buf.toString('base64')}`;
}

// Keep exact order matching tests/test_slice7_walkthrough_ui.py
const FONT_CSS = [
  `@font-face { font-family: "Newsreader"; font-weight: 400 600; font-style: normal; src: url("${woff2DataUri('web/fonts/newsreader-var.woff2')}") format("woff2"); }`,
  `@font-face { font-family: "Instrument Sans"; font-weight: 400 700; font-style: normal; src: url("${woff2DataUri('web/vendor/field-kit-design/fonts/instrument-sans-var.woff2')}") format("woff2"); }`,
  `@font-face { font-family: "Martian Mono"; font-weight: 300 600; font-style: normal; src: url("${woff2DataUri('web/vendor/field-kit-design/fonts/martian-mono-var.woff2')}") format("woff2"); }`,
].join('\n');

const THEMES = {
  light: {
    paper: '#EDEBE6',
    paperHi: '#F5F3EE',
    paperLo: '#E3E0D9',
    ink: '#1B1B22',
    ink2: '#3A3A44',
    ink3: '#52525C',
    cy: '#1F3FA8',
    cySoft: '#DFE4F2',
    verm: '#D8432A',
    vermInk: '#A82B16',
    vermSoft: '#F3DFDA',
    rule: '#B5B2AB',
    grid: '#D5D2CA',
    onBadge: '#FFFFFF',
    label: 'Light',
  },
  dark: {
    paper: '#0A1834',
    paperHi: '#10224A',
    paperLo: '#07122A',
    ink: '#E9E6DD',
    ink2: '#C8CCD6',
    ink3: '#9FAAC0',
    cy: '#88AEFF',
    cySoft: '#1B3368',
    verm: '#EE5C40',
    vermInk: '#FF9680',
    vermSoft: '#351F2E',
    rule: '#435578',
    grid: '#172A50',
    onBadge: '#0A1834',
    label: 'Dark',
  },
};

function esc(s) {
  return s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function textLine(x, y, text, cls, size, fill, maxW, extra = '') {
  return `  <text x="${x}" y="${y}" class="${cls}" font-size="${size}" fill="${fill}" data-max-w="${maxW}"${extra}>${esc(text)}</text>`;
}

function renderCard({
  x,
  y,
  w,
  h,
  title,
  lines,
  fill,
  stroke,
  headerFill,
  headerStroke,
  titleFill,
  dashed = false,
  strokeWidth = 1.2,
}) {
  const dashAttr = dashed ? ' stroke-dasharray="6 4"' : '';
  const padX = 12;
  const maxW = w - padX * 2;
  const out = [];
  out.push(
    `  <rect x="${x}" y="${y}" width="${w}" height="${h}" fill="${fill}" stroke="${stroke}" stroke-width="${strokeWidth}"${dashAttr}/>`,
  );
  if (headerFill) {
    out.push(
      `  <rect x="${x}" y="${y}" width="${w}" height="26" fill="${headerFill}" stroke="${headerStroke ?? stroke}" stroke-width="1"/>`,
    );
    out.push(
      textLine(
        x + padX,
        y + 17,
        title,
        'mono',
        10,
        titleFill,
        maxW,
        ' font-weight="600"',
      ),
    );
  } else {
    out.push(
      textLine(
        x + padX,
        y + 20,
        title,
        'mono',
        10,
        titleFill,
        maxW,
        ' font-weight="600"',
      ),
    );
  }
  let curY = headerFill ? y + 45 : lines.length <= 2 ? y + 38 : y + 40;
  for (const ln of lines) {
    const cls = ln.cls ?? 'sans';
    const size = ln.size ?? (cls === 'mono' ? 9.5 : 11.5);
    const step = ln.step ?? (cls === 'mono' ? 17 : 18);
    const extra = ln.weight ? ` font-weight="${ln.weight}"` : '';
    out.push(textLine(x + padX, curY, ln.text, cls, size, ln.fill, maxW, extra));
    curY += step;
  }
  return out.join('\n');
}

function renderPlate(mode) {
  const c = THEMES[mode];
  const W = 1280;
  const H = 820;
  const idSuffix = mode;

  const cards = [
    // LANE 1: Offline Corpus & Bundles (x=40..368, w=328)
    renderCard({
      x: 40,
      y: 160,
      w: 328,
      h: 112,
      title: 'SYNTHETIC CORPUS · claims-pii-v1',
      fill: c.paperHi,
      stroke: c.ink,
      headerFill: c.cySoft,
      headerStroke: c.cy,
      titleFill: c.cy,
      lines: [
        { text: '500 regression claims (100 dev · 400 held-out)', fill: c.ink },
        { text: '24 disjoint presets · 6 adversarial strata', fill: c.ink2 },
        { text: '62 OOD + 40 clean + 30 homonym probes', fill: c.ink2 },
        { text: 'Independent span oracle · SHA-256 stream', cls: 'mono', fill: c.ink3 },
      ],
    }),
    renderCard({
      x: 40,
      y: 290,
      w: 328,
      h: 112,
      title: 'CPU EVALUATION & FAULT SUITE',
      fill: c.paperHi,
      stroke: c.ink,
      headerFill: c.cySoft,
      headerStroke: c.cy,
      titleFill: c.cy,
      lines: [
        { text: '400 held-out claims · CPU eval (RE2)', fill: c.ink },
        { text: '0 / 400 in-dist leaks · 400 / 400 exact', fill: c.ink2 },
        { text: '9 / 9 rule-drop controls blocked (422)', cls: 'mono', fill: c.vermInk },
        {
          text: 'OOD recall 70.1% (61 / 87) · 14 / 62 snippets leak',
          cls: 'sans',
          size: 10.6,
          fill: c.ink2,
        },
      ],
    }),
    renderCard({
      x: 40,
      y: 420,
      w: 328,
      h: 98,
      title: 'ALLOWLISTED BUNDLE EXPORTER',
      fill: c.paperLo,
      stroke: c.ink,
      titleFill: c.cy,
      lines: [
        { text: 'Masks 24 presets + leak gate before export', fill: c.ink },
        { text: '0 raw PII canaries in bodies/<sha>', cls: 'mono', fill: c.ink2 },
        { text: 'Content-addressed SHA-256 manifest tree', cls: 'mono', fill: c.ink3 },
      ],
    }),
    renderCard({
      x: 40,
      y: 536,
      w: 328,
      h: 122,
      title: 'VERIFIED SAMPLE BUNDLE',
      fill: c.paperHi,
      stroke: c.cy,
      strokeWidth: 1.6,
      headerFill: c.cySoft,
      headerStroke: c.cy,
      titleFill: c.cy,
      lines: [
        { text: `bundles/ · ${BUNDLES_SIZE_LABEL}`, cls: 'mono', fill: c.ink },
        { text: 'field.example-run.v1 · 24 preset traces', fill: c.ink2 },
        { text: '400-claim eval & OOD benchmark JSON', fill: c.ink2 },
        { text: 'Verified by: pii-proxy verify-bundle', cls: 'mono', fill: c.cy, weight: '600' },
      ],
    }),

    // LANE 2: Sandboxed Proxy Service (x=400..856, w=456)
    renderCard({
      x: 400,
      y: 160,
      w: 456,
      h: 84,
      title: 'EDGE PROXY + SESSION AUTHORITY',
      fill: c.paperHi,
      stroke: c.ink,
      headerFill: c.cySoft,
      headerStroke: c.cy,
      titleFill: c.cy,
      lines: [
        { text: '/claims/pii-masking-proxy/ · Origin + session cookie', fill: c.ink },
        { text: 'GET sets no cookie · visitor POST <= 2,048 B in RAM', cls: 'mono', fill: c.ink3 },
      ],
    }),
    renderCard({
      x: 400,
      y: 262,
      w: 456,
      h: 98,
      title: 'RE2 TOKENIZER + BIJECTIVE ESCAPER',
      fill: c.paperHi,
      stroke: c.ink,
      headerFill: c.cySoft,
      headerStroke: c.cy,
      titleFill: c.cy,
      lines: [
        { text: '9 classes: PER SSN CLM DOB PHN EMAIL ADDR BANK MED', fill: c.ink },
        { text: 'ABA mod-10 · NPI Luhn · SSA filter · longest span', cls: 'mono', fill: c.ink2 },
        { text: 'Literal [SSN_01] -> [\\SSN_01] · byte-keyed vault', cls: 'mono', fill: c.ink3 },
      ],
    }),
    renderCard({
      x: 400,
      y: 378,
      w: 220,
      h: 124,
      title: 'PATH A · PRESET SQLITE',
      fill: c.paperLo,
      stroke: c.ink,
      titleFill: c.cy,
      lines: [
        { text: 'v1/<sandbox>_<gen>.db', cls: 'mono', size: 9, fill: c.ink2, step: 18 },
        { text: 'Redacted vault + role reveal', size: 11, fill: c.ink, step: 18 },
        { text: 'SHA-256 + keyed HMAC chain', size: 11, fill: c.ink, step: 18 },
        { text: 'Anti-truncation · reset sweep', cls: 'mono', size: 8.8, fill: c.ink3, step: 16 },
      ],
    }),
    renderCard({
      x: 636,
      y: 378,
      w: 220,
      h: 124,
      title: 'PATH B · VISITOR RAM',
      fill: c.paperHi,
      stroke: c.ink,
      strokeWidth: 1.5,
      dashed: true,
      titleFill: c.vermInk,
      lines: [
        { text: '<= 2,048 B raw UTF-8 · no-store', cls: 'mono', size: 8.8, fill: c.vermInk, step: 18 },
        { text: 'Transient RAM vault (TTL)', size: 11, fill: c.ink, step: 18 },
        { text: 'Ephemeral-keyed HMAC ring', size: 11, fill: c.ink, step: 18 },
        { text: '0 SQLite · 0 logs · 0 temp files', cls: 'mono', size: 8.5, fill: c.ink3, step: 16 },
      ],
    }),
    renderCard({
      x: 400,
      y: 520,
      w: 456,
      h: 64,
      title: 'FAIL-CLOSED OUTBOUND LEAK GATE',
      fill: c.vermSoft,
      stroke: c.verm,
      strokeWidth: 1.6,
      titleFill: c.vermInk,
      lines: [
        { text: '1) Vault canaries · 2) 9-rule NFKC RE2 scan', fill: c.ink, step: 17 },
        { text: 'Any hit -> HTTP 422 · 0 bytes cross trust boundary', cls: 'mono', fill: c.vermInk, weight: '600' },
      ],
    }),
    renderCard({
      x: 400,
      y: 596,
      w: 456,
      h: 62,
      title: 'EXACT BYTE RESTORATION GATE',
      fill: c.paperHi,
      stroke: c.ink,
      titleFill: c.cy,
      lines: [
        { text: 'Resolves [TYPE_NN] · unescapes [\\TYPE_NN] · SHA-256', fill: c.ink, step: 17 },
        { text: 'Unknown or altered token -> HTTP 422 fail closed', cls: 'mono', fill: c.ink3 },
      ],
    }),

    // LANE 3: Outbound Targets & Standalone (x=916..1240, w=324)
    renderCard({
      x: 916,
      y: 160,
      w: 324,
      h: 110,
      title: 'PRESET BUNDLE REPLAY (PATH A)',
      fill: c.paperHi,
      stroke: c.ink,
      headerFill: c.cySoft,
      headerStroke: c.cy,
      titleFill: c.cy,
      lines: [
        { text: 'Matches SHA-256(masked_payload) to', fill: c.ink },
        { text: 'verified sample preset bundle', fill: c.ink2 },
        { text: 'Returns structured claim draft over', fill: c.ink2 },
        { text: '[TYPE_NN] tokens for restoration', cls: 'mono', fill: c.ink3 },
      ],
    }),
    renderCard({
      x: 916,
      y: 286,
      w: 324,
      h: 110,
      title: 'CLAIM RULES ENGINE (PATH B)',
      fill: c.paperLo,
      stroke: c.ink,
      titleFill: c.vermInk,
      lines: [
        { text: 'Visitor text · deterministic rules only', cls: 'mono', fill: c.vermInk },
        { text: 'Places [PER_01], [CLM_01], [BANK_01]', fill: c.ink },
        { text: 'into intake summary fields so live', fill: c.ink2 },
        { text: 'byte restoration runs end-to-end', cls: 'mono', fill: c.ink3 },
      ],
    }),
    renderCard({
      x: 916,
      y: 412,
      w: 324,
      h: 112,
      title: 'STANDALONE & STATIC FALLBACK',
      fill: c.paperHi,
      stroke: c.ink,
      titleFill: c.cy,
      lines: [
        { text: 'Loopback: ./scripts/walkthrough.sh', cls: 'mono', fill: c.ink },
        { text: '127.0.0.1 only · no outbound calls at runtime', size: 10.6, fill: c.ink2 },
        { text: 'Offline API: UI browses verified static', fill: c.ink2 },
        { text: 'presets; live POST mutations fail closed', cls: 'mono', fill: c.ink3 },
      ],
    }),
    renderCard({
      x: 916,
      y: 540,
      w: 324,
      h: 118,
      title: 'CLAIMS INTAKE WORKBENCH',
      fill: c.paperHi,
      stroke: c.ink,
      headerFill: c.cySoft,
      headerStroke: c.cy,
      titleFill: c.cy,
      lines: [
        { text: 'TypeScript · Preact · Vite · SSR', cls: 'mono', fill: c.ink3 },
        { text: '1. Overview & 9-class leak benchmark', fill: c.ink },
        { text: '2. Claim inspector + visitor preview', fill: c.ink },
        { text: '3. Hash-chained audit & method views', fill: c.ink },
      ],
    }),
  ].join('\n\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-labelledby="pii-arch-t-${idSuffix} pii-arch-d-${idSuffix}">
  <title id="pii-arch-t-${idSuffix}">pii-masking-proxy: split-boundary architecture (${c.label})</title>
  <desc id="pii-arch-d-${idSuffix}">Three-lane architecture for pii-masking-proxy in a fictional insurer claims intake workflow. Lane 1: Offline synthetic corpus claims-pii-v1, deterministic CPU evaluation and fault controls, allowlisted masked-only bundle exporter, and verified sample bundle. Lane 2: Sandboxed AF_UNIX proxy with RE2 tokenizer, bijective placeholder escaper, split Path A preset SQLite ledger and Path B visitor RAM-only ring, fail-closed outbound leak gate, and exact byte restoration gate. Lane 3: Outbound targets across the trust boundary (Path A verified preset replay, Path B deterministic claim rules engine), standalone loopback sandbox with static fallback, and claims intake web workbench.</desc>
  <defs>
    <style>
${FONT_CSS}
      .serif { font-family: "Newsreader", Georgia, serif; }
      .sans  { font-family: "Instrument Sans", "DejaVu Sans", sans-serif; }
      .mono  { font-family: "Martian Mono", "DejaVu Sans Mono", monospace; font-variant-numeric: tabular-nums; }
    </style>
    <pattern id="dotgrid-${idSuffix}" width="20" height="20" patternUnits="userSpaceOnUse">
      <circle cx="1" cy="1" r="0.85" fill="${c.grid}"/>
    </pattern>
    <marker id="arr-cy-${idSuffix}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 Z" fill="${c.cy}"/>
    </marker>
    <marker id="arr-verm-${idSuffix}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 Z" fill="${c.verm}"/>
    </marker>
    <marker id="arr-ink-${idSuffix}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 Z" fill="${c.ink2}"/>
    </marker>
  </defs>

  <!-- Ground & Technical Border -->
  <rect width="${W}" height="${H}" fill="${c.paper}"/>
  <rect width="${W}" height="${H}" fill="url(#dotgrid-${idSuffix})"/>
  <rect x="20" y="20" width="${W - 40}" height="${H - 40}" fill="none" stroke="${c.ink}" stroke-width="1.5"/>

  <!-- Header & Atlas Title Block -->
  <line x1="20" y1="98" x2="${W - 20}" y2="98" stroke="${c.rule}" stroke-width="1"/>
  <text x="40" y="58" class="serif" font-size="23.5" font-weight="600" fill="${c.ink}" data-max-w="820">pii-masking-proxy · Split-Boundary Claims Intake Proxy</text>
  <text x="40" y="81" class="sans" font-size="12.5" fill="${c.ink2}" data-max-w="820">Deterministic RE2 masking, fail-closed outbound leak gate, and exact UTF-8 byte restoration</text>

  <rect x="890" y="32" width="350" height="54" fill="${c.paperHi}" stroke="${c.rule}" stroke-width="1"/>
  <text x="906" y="54" class="mono" font-size="10.5" font-weight="600" fill="${c.ink}" data-max-w="318">DWG PII-01 · REV C · v0.1.0</text>
  <text x="906" y="73" class="mono" font-size="9.5" fill="${c.ink3}" data-max-w="318">FICTIONAL INSURER · CLAIMS INTAKE · MIT</text>

  <!-- Lane Headers -->
  <circle cx="52" cy="124" r="11" fill="${c.cy}"/>
  <text x="52" y="128" text-anchor="middle" class="mono" font-size="10.5" font-weight="600" fill="${c.onBadge}" data-max-w="20">1</text>
  <text x="72" y="129" class="serif" font-size="18.5" font-weight="600" fill="${c.ink}" data-max-w="296">Offline Corpus &amp; Bundles</text>
  <text x="40" y="147" class="mono" font-size="9" fill="${c.ink3}" data-max-w="328">public seed · CPU CI · 0 raw PII</text>

  <circle cx="412" cy="124" r="11" fill="${c.cy}"/>
  <text x="412" y="128" text-anchor="middle" class="mono" font-size="10.5" font-weight="600" fill="${c.onBadge}" data-max-w="20">2</text>
  <text x="432" y="129" class="serif" font-size="18.5" font-weight="600" fill="${c.ink}" data-max-w="424">Sandboxed Proxy Service</text>
  <text x="400" y="147" class="mono" font-size="9" fill="${c.ink3}" data-max-w="456">AF_UNIX · PrivateNetwork=yes · LimitCORE=0</text>

  <circle cx="928" cy="124" r="11" fill="${c.cy}"/>
  <text x="928" y="128" text-anchor="middle" class="mono" font-size="10.5" font-weight="600" fill="${c.onBadge}" data-max-w="20">3</text>
  <text x="948" y="129" class="serif" font-size="18.5" font-weight="600" fill="${c.ink}" data-max-w="292">Targets &amp; Standalone</text>
  <text x="916" y="147" class="mono" font-size="9" fill="${c.ink3}" data-max-w="324">masked [TYPE_NN] tokens only</text>

  <!-- Cards -->
${cards}

  <!-- Vertical Connectors inside Lane 1 -->
  <path d="M 204 272 V 287" fill="none" stroke="${c.cy}" stroke-width="1.6" marker-end="url(#arr-cy-${idSuffix})"/>
  <path d="M 204 402 V 417" fill="none" stroke="${c.cy}" stroke-width="1.6" marker-end="url(#arr-cy-${idSuffix})"/>
  <path d="M 204 518 V 533" fill="none" stroke="${c.cy}" stroke-width="1.6" marker-end="url(#arr-cy-${idSuffix})"/>

  <!-- Vertical Connectors inside Lane 2 -->
  <path d="M 628 244 V 259" fill="none" stroke="${c.cy}" stroke-width="1.6" marker-end="url(#arr-cy-${idSuffix})"/>
  <path d="M 510 360 V 375" fill="none" stroke="${c.cy}" stroke-width="1.6" marker-end="url(#arr-cy-${idSuffix})"/>
  <path d="M 746 360 V 375" fill="none" stroke="${c.cy}" stroke-width="1.6" marker-end="url(#arr-cy-${idSuffix})"/>
  <path d="M 510 502 V 517" fill="none" stroke="${c.verm}" stroke-width="1.8" marker-end="url(#arr-verm-${idSuffix})"/>
  <path d="M 746 502 V 517" fill="none" stroke="${c.verm}" stroke-width="1.8" marker-end="url(#arr-verm-${idSuffix})"/>

  <!-- Trust Boundary Wall -->
  <line x1="886" y1="154" x2="886" y2="664" stroke="${c.verm}" stroke-width="2.4" stroke-dasharray="7 5"/>
  <rect x="875" y="408" width="22" height="192" rx="2" fill="${c.verm}"/>
  <text x="889" y="504" text-anchor="middle" transform="rotate(-90 889 504)" class="mono" font-size="9" font-weight="600" fill="${c.onBadge}" letter-spacing="0.8">OUTBOUND TRUST BOUNDARY</text>

  <!-- Cross-Boundary Outbound Connectors (Track x=865, left of wall pill) -->
  <path d="M 856 552 H 865 V 206 H 913" fill="none" stroke="${c.verm}" stroke-width="1.8" marker-end="url(#arr-verm-${idSuffix})"/>
  <path d="M 865 332 H 913" fill="none" stroke="${c.verm}" stroke-width="1.8" marker-end="url(#arr-verm-${idSuffix})"/>

  <!-- Cross-Boundary Return Connectors (Track x=905, right of wall pill) -->
  <path d="M 916 238 H 905 V 628 H 859" fill="none" stroke="${c.ink2}" stroke-width="1.5" stroke-dasharray="5 3" marker-end="url(#arr-ink-${idSuffix})"/>
  <path d="M 916 364 H 905" fill="none" stroke="${c.ink2}" stroke-width="1.5" stroke-dasharray="5 3"/>

  <!-- Bottom Verified Bundle Bus (Lane 1 -> Lane 3, clean dedicated corridor y=682) -->
  <path d="M 204 658 V 682 H 1078 V 661" fill="none" stroke="${c.cy}" stroke-width="1.5" stroke-dasharray="5 4" marker-end="url(#arr-cy-${idSuffix})"/>
  <rect x="468" y="671" width="320" height="20" rx="2" fill="${c.paper}"/>
  <text x="628" y="684" text-anchor="middle" class="mono" font-size="9" font-weight="600" fill="${c.cy}" data-max-w="304">verified bundle -&gt; static presets &amp; replay</text>

  <!-- Legend & Footer Strip -->
  <line x1="40" y1="708" x2="1240" y2="708" stroke="${c.rule}" stroke-width="1"/>

  <rect x="40" y="721" width="14" height="14" fill="${c.cySoft}" stroke="${c.cy}" stroke-width="1.4"/>
  <text x="62" y="732" class="mono" font-size="9.5" fill="${c.ink2}" data-max-w="240">Verified sample bundle</text>

  <rect x="332" y="721" width="14" height="14" fill="${c.vermSoft}" stroke="${c.verm}" stroke-width="1.4"/>
  <text x="354" y="732" class="mono" font-size="9.5" fill="${c.ink2}" data-max-w="250">Fail-closed leak boundary</text>

  <rect x="640" y="721" width="14" height="14" fill="${c.paperHi}" stroke="${c.ink}" stroke-width="1.4" stroke-dasharray="4 3"/>
  <text x="662" y="732" class="mono" font-size="9.5" fill="${c.ink2}" data-max-w="250">Visitor RAM-only (0 temp files)</text>

  <rect x="948" y="721" width="14" height="14" fill="${c.paperLo}" stroke="${c.ink}" stroke-width="1.4"/>
  <text x="970" y="732" class="mono" font-size="9.5" fill="${c.ink2}" data-max-w="260">Deterministic CPU / rules</text>

  <text x="40" y="760" class="mono" font-size="9.5" fill="${c.ink3}" data-max-w="1200">CPU evaluation: 0 / 400 in-distribution leaks (400 / 400 byte-exact); OOD recall 70.1% (61 / 87), 14 / 62 snippets leak (22.6%; see README Limits).</text>
  <text x="40" y="779" class="mono" font-size="9.5" fill="${c.ink3}" data-max-w="1200">Demo · fictional insurer claims intake · synthetic presets (claims-pii-v1) · visitor text processed in RAM only.</text>
</svg>
`;
}

const lightOut = resolve(DOCS_DIR, 'architecture.svg');
const darkOut = resolve(DOCS_DIR, 'architecture-dark.svg');
const lightSvg = renderPlate('light');
const darkSvg = renderPlate('dark');
writeFileSync(lightOut, lightSvg, 'utf8');
writeFileSync(darkOut, darkSvg, 'utf8');
process.stdout.write(
  `generated docs/architecture.svg (${lightSvg.length} B) and docs/architecture-dark.svg (${darkSvg.length} B)\n`,
);
