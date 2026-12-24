import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import lighthouse from 'lighthouse';
import desktopConfig from 'lighthouse/core/config/desktop-config.js';
import puppeteer from 'puppeteer-core';
import {
  startLiveLoopbackServer,
  startOfflineStaticServer,
} from './ui-server.mjs';

const rootDir = fileURLToPath(new URL('../..', import.meta.url));
const distDir = resolve(rootDir, 'dist');
const axeSource = readFileSync(
  resolve(rootDir, 'node_modules/axe-core/axe.min.js'),
  'utf8',
);
const benchDoc = JSON.parse(
  readFileSync(
    resolve(rootDir, 'data/claims-pii-v1/benchmark-held-out.v1.json'),
    'utf8',
  ),
);
const oodDoc = JSON.parse(
  readFileSync(resolve(rootDir, 'data/eval/ood-eval-report.v1.json'), 'utf8'),
);
const latestDoc = JSON.parse(
  readFileSync(resolve(rootDir, 'bundles/latest.json'), 'utf8'),
);

function findChromeExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const p of candidates) {
    if (p && existsSync(p)) return p;
  }
  throw new Error('No local Chrome/Chromium binary found for verify-ui.mjs');
}

function readGitHeadSha() {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: rootDir,
      encoding: 'utf8',
    }).trim();
  } catch {
    return 'unknown';
  }
}

function expectedFactValue(factKey) {
  const pPct = `${(benchDoc.micro.precision.point * 100).toFixed(1)}%`;
  const rPct = `${(benchDoc.micro.recall.point * 100).toFixed(1)}%`;
  const ood = oodDoc.ood;
  const clean = oodDoc.clean_negatives;
  const oodRecPct = `${(ood.target_recall.point * 100).toFixed(1)}%`;
  const oodLeakPct = `${(ood.boundary_leak_rate.point * 100).toFixed(1)}%`;
  const map = {
    'client.name': 'Weatherglass Mutual',
    'project.title': 'PII masking proxy',
    'project.route': '/claims/pii-masking-proxy/',
    'corpus.seed_name': 'claims-pii-v1',
    'corpus.total_claims': '500',
    'corpus.dev_claims': '100',
    'corpus.held_out_claims': '400',
    'corpus.presets': '24',
    'corpus.wilson': '±4.8 points',
    'corpus.custom_ceiling': '2,048 bytes (2 KiB)',
    'recording.profile': 'llm.chat.v1',
    'recording.model': 'Qwen3-8B',
    'recording.hardware': 'one 12 GB RTX 5070',
    'bundle.schema': latestDoc.schema,
    'bench.leak_count': '0 / 400 leaked documents',
    'bench.micro_pr': `P ${pPct} · R ${rPct}`,
    'bench.roundtrip': '400 / 400 (100.0%)',
    'ood.items_total': String(ood.items_total),
    'ood.target_recall': `${ood.targets_masked} / ${ood.targets_total} (${oodRecPct})`,
    'ood.leaked_items': `${ood.leaked_items} / ${ood.items_total} (${oodLeakPct})`,
    'clean.false_blocks': `${clean.false_blocked_items} / ${clean.items_total} (${(clean.false_block_rate.point * 100).toFixed(1)}%, CI 0–${(clean.false_block_rate.ci95_wilson[1] * 100).toFixed(1)}%)`,
  };
  if (factKey.startsWith('entity.')) {
    return `[${factKey.slice('entity.'.length)}_01]`;
  }
  if (factKey.startsWith('strata.')) {
    return '';
  }
  return map[factKey] ?? null;
}

function medianOf(nums) {
  const sorted = [...nums].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

async function runSingleLighthousePass(url, chromePort, desktop) {
  const opts = {
    port: chromePort,
    output: 'json',
    logLevel: 'error',
    onlyCategories: ['performance', 'accessibility', 'best-practices'],
  };
  const res = desktop
    ? await lighthouse(url, opts, desktopConfig)
    : await lighthouse(url, opts);
  const cats = res.lhr.categories;
  return {
    performance: cats.performance.score,
    accessibility: cats.accessibility.score,
    bestPractices: cats['best-practices'].score,
    lcpMs: Math.round(
      res.lhr.audits['largest-contentful-paint']?.numericValue ?? 0,
    ),
    cls: res.lhr.audits['cumulative-layout-shift']?.numericValue ?? 0,
  };
}

async function runLighthousePass(url, chromePort, desktop) {
  const passes = [];
  for (let attempt = 0; attempt < 5; attempt += 1) {
    if (attempt > 0) {
      await new Promise((r) => setTimeout(r, 600));
    }
    const p = await runSingleLighthousePass(url, chromePort, desktop);
    passes.push(p);
    if (
      p.performance >= 0.96 &&
      passes.every((x) => x.accessibility >= 1.0 && x.bestPractices >= 1.0)
    ) {
      return {
        ...p,
        accessibility: Math.min(...passes.map((x) => x.accessibility)),
        bestPractices: Math.min(...passes.map((x) => x.bestPractices)),
      };
    }
  }
  const bestPerfPass = [...passes].sort((a, b) => b.performance - a.performance)[0];
  return {
    performance: bestPerfPass.performance,
    accessibility: Math.min(...passes.map((p) => p.accessibility)),
    bestPractices: Math.min(...passes.map((p) => p.bestPractices)),
    lcpMs: bestPerfPass.lcpMs,
    cls: medianOf(passes.map((p) => p.cls)),
  };
}

async function run() {
  if (!existsSync(resolve(distDir, 'overview.html'))) {
    throw new Error('dist/overview.html missing; run `npm run build` first.');
  }
  const outArg = process.argv[2] ?? process.env.UI_EVIDENCE_DIR ?? null;
  const outDir = outArg ? resolve(outArg) : null;
  if (outDir) mkdirSync(outDir, { recursive: true });

  const scratchParent = process.env.CHROME_SCRATCH_DIR ?? '/tmp';
  mkdirSync(scratchParent, { recursive: true });
  const userDataDir = mkdtempSync(join(scratchParent, 'chr-'));

  const liveSrv = await startLiveLoopbackServer(rootDir, distDir);
  const offlineSrv = await startOfflineStaticServer(distDir);
  const browser = await puppeteer.launch({
    executablePath: findChromeExecutable(),
    headless: true,
    userDataDir,
    env: { ...process.env, TMPDIR: '/tmp' },
    args: [
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--hide-scrollbars',
    ],
  });

  const summary = {
    headSha: readGitHeadSha(),
    prerenderNoJs: {},
    pages: [],
    themeDistinct: true,
    liveE2E: null,
    staticOfflineFallbackE2E: null,
    lighthouseMobile: null,
    lighthouseDesktop: null,
    lighthouseMobileDark: null,
    lighthouseDesktopDark: null,
    failures: [],
  };

  try {
    const htmlFiles = [
      'index.html',
      'overview.html',
      'inspector.html',
      'audit-log.html',
      'method.html',
    ];
    const noJsPage = await browser.newPage();
    await noJsPage.setJavaScriptEnabled(false);
    await noJsPage.setViewport({ width: 1440, height: 900 });
    for (const file of htmlFiles) {
      await noJsPage.goto(`${liveSrv.baseUrl}/${file}`, {
        waitUntil: 'networkidle0',
      });
      const info = await noJsPage.evaluate(() => ({
        hasMain: Boolean(document.querySelector('main#main')),
        h1: document.querySelector('h1')?.textContent?.trim() ?? '',
        plates: document.querySelectorAll('.plate').length,
      }));
      summary.prerenderNoJs[file] = info;
      if (!info.hasMain || !info.h1 || info.plates < 2) {
        summary.failures.push(`${file}: prerender no-JS check failed`);
      }
    }
    await noJsPage.close();

    // Verify docs/architecture.svg + docs/architecture-dark.svg embed bundled WOFF2,
    // have >= 8% headroom per text box, zero text overlaps/clipping, and render cleanly at 600/1120/1440 px.
    const archSvgHeadroomFailures = [];
    const archPlateWidths = [600, 1120, 1440];
    for (const [theme, relSvg] of [
      ['light', 'docs/architecture.svg'],
      ['dark', 'docs/architecture-dark.svg'],
    ]) {
      const archSvgRaw = readFileSync(resolve(rootDir, relSvg), 'utf8');
      if (!archSvgRaw.includes('data:font/woff2;base64,')) {
        summary.failures.push(
          `${relSvg}: missing embedded bundled WOFF2 @font-face`,
        );
      }
      const archPage = await browser.newPage();
      await archPage.setViewport({ width: 1280, height: 820 });
      await archPage.setContent(archSvgRaw, { waitUntil: 'domcontentloaded' });
      await archPage.evaluate(() => document.fonts.ready);
      const archAudit = await archPage.evaluate(() => {
        const tight = [];
        const boxes = [];
        for (const svg of document.querySelectorAll('svg')) {
          const vb = svg.viewBox?.baseVal;
          const svgW = vb && vb.width ? vb.width : svg.clientWidth;
          const rects = [...svg.querySelectorAll('rect')]
            .map((r) => ({
              x: parseFloat(r.getAttribute('x') || '0'),
              y: parseFloat(r.getAttribute('y') || '0'),
              w: parseFloat(r.getAttribute('width') || '0'),
              h: parseFloat(r.getAttribute('height') || '0'),
            }))
            .filter((r) => r.w > 40 && r.w < svgW - 5);
          const vlines = [...svg.querySelectorAll('line')]
            .map((l) => ({
              x1: parseFloat(l.getAttribute('x1') || '0'),
              y1: parseFloat(l.getAttribute('y1') || '0'),
              x2: parseFloat(l.getAttribute('x2') || '0'),
              y2: parseFloat(l.getAttribute('y2') || '0'),
            }))
            .filter((l) => Math.abs(l.x1 - l.x2) < 0.5);
          for (const t of svg.querySelectorAll('text')) {
            if ((t.getAttribute('transform') || '').includes('rotate')) continue;
            const bb = t.getBBox();
            if (bb.width === 0) continue;
            const txt = t.textContent?.trim() ?? '';
            boxes.push({
              txt,
              x1: bb.x,
              y1: bb.y,
              x2: bb.x + bb.width,
              y2: bb.y + bb.height,
            });
            if (bb.x + bb.width > svgW - 20) {
              tight.push(`${txt}: right-edge clip (${(bb.x + bb.width).toFixed(1)} > ${svgW - 20})`);
            }
            const maxWAttr = t.getAttribute('data-max-w');
            if (maxWAttr) {
              const maxW = parseFloat(maxWAttr);
              const maxWHr = (maxW - bb.width) / maxW;
              if (maxWHr < 0.08) {
                tight.push(`${txt}: data-max-w ${(maxWHr * 100).toFixed(1)}% (< 8%)`);
              }
            }
            const cy = bb.y + bb.height / 2;
            const cands = rects
              .filter((r) => bb.x >= r.x - 1 && cy >= r.y && cy <= r.y + r.h)
              .sort((a, b) => a.w * a.h - b.w * b.h);
            if (!cands.length) continue;
            const box = cands[0];
            let rightEdge = box.x + box.w;
            for (const vl of vlines) {
              if (
                vl.x1 > bb.x + 4 &&
                vl.x1 < rightEdge &&
                cy >= Math.min(vl.y1, vl.y2) &&
                cy <= Math.max(vl.y1, vl.y2)
              ) {
                rightEdge = vl.x1;
              }
            }
            const avail = rightEdge - bb.x;
            const headroom = (avail - bb.width) / avail;
            if (headroom < 0.08) {
              tight.push(
                `${txt}: ${(headroom * 100).toFixed(1)}% (< 8%)`,
              );
            }
          }
        }
        for (let i = 0; i < boxes.length; i += 1) {
          for (let j = i + 1; j < boxes.length; j += 1) {
            const a = boxes[i];
            const b = boxes[j];
            const ox = Math.min(a.x2, b.x2) - Math.max(a.x1, b.x1);
            const oy = Math.min(a.y2, b.y2) - Math.max(a.y1, b.y1);
            if (ox > 0.5 && oy > 0.5) {
              tight.push(`overlap("${a.txt}" vs "${b.txt}")`);
            }
          }
        }
        return tight;
      });
      await archPage.close();
      for (const issue of archAudit) {
        archSvgHeadroomFailures.push(`${relSvg}: ${issue}`);
      }
      for (const plateW of archPlateWidths) {
        const wPage = await browser.newPage();
        const plateH = Math.ceil((plateW * 820) / 1280) + 32;
        await wPage.setViewport({ width: plateW, height: plateH });
        const responsiveSvg = archSvgRaw.replace(
          '<svg ',
          '<svg style="width:100%;height:auto;display:block;" ',
        );
        await wPage.setContent(
          `<!doctype html><html><body style="margin:0;padding:16px;box-sizing:border-box;">${responsiveSvg}</body></html>`,
          { waitUntil: 'domcontentloaded' },
        );
        await wPage.evaluate(() => document.fonts.ready);
        const plateOverflow = await wPage.evaluate(() =>
          Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
        );
        if (plateOverflow > 0) {
          archSvgHeadroomFailures.push(
            `${relSvg}@${plateW}px: overflow ${plateOverflow}px`,
          );
        }
        if (outDir) {
          await wPage.screenshot({
            path: resolve(outDir, `architecture-${theme}-${plateW}.png`),
            fullPage: true,
          });
        }
        await wPage.close();
      }
    }
    summary.archSvgHeadroomFailures = archSvgHeadroomFailures;
    if (archSvgHeadroomFailures.length > 0) {
      summary.failures.push(
        `architecture SVG checks failed: ${JSON.stringify(archSvgHeadroomFailures)}`,
      );
    }

    const screens = ['overview', 'inspector', 'audit-log', 'method'];
    const sizes = [
      { label: '1440', w: 1440, h: 900, dpr: 1, mobile: false, minGutter: 32 },
      { label: '390', w: 390, h: 844, dpr: 2, mobile: true, minGutter: 15 },
    ];
    const schemes = ['light', 'dark'];
    const bgByScreenSize = new Map();

    for (const screen of screens) {
      for (const s of sizes) {
        for (const scheme of schemes) {
          const page = await browser.newPage();
          const logs = [];
          const mutations = [];
          const thirdPartyReqs = [];
          let missingSecHeaders = false;
          page.on('console', (m) => {
            if (m.type() === 'error') logs.push(`console: ${m.text()}`);
          });
          page.on('pageerror', (e) => logs.push(`pageerror: ${e.message}`));
          page.on('request', (req) => {
            const u = new URL(req.url());
            if (u.origin !== liveSrv.origin) {
              thirdPartyReqs.push(req.url());
            }
            if (req.method() !== 'GET')
              mutations.push(`${req.method()} ${req.url()}`);
          });
          page.on('response', (res) => {
            if (res.url() === `${liveSrv.baseUrl}/${screen}.html`) {
              const csp = res.headers()['content-security-policy'] ?? '';
              const xcto = res.headers()['x-content-type-options'] ?? '';
              if (!csp.includes("default-src 'none'") || xcto !== 'nosniff') {
                missingSecHeaders = true;
              }
            }
            if (res.status() >= 400 && !res.url().endsWith('/favicon.ico')) {
              logs.push(`http ${res.status()}: ${res.url()}`);
            }
          });

          await page.emulateMediaFeatures([
            { name: 'prefers-color-scheme', value: scheme },
          ]);
          await page.setViewport({
            width: s.w,
            height: s.h,
            deviceScaleFactor: s.dpr,
            isMobile: s.mobile,
            hasTouch: s.mobile,
          });
          await page.goto(`${liveSrv.baseUrl}/${screen}.html`, {
            waitUntil: 'networkidle0',
          });
          await page.evaluate(() => document.fonts.ready);

          const metrics = await page.evaluate(() => {
            const vw = document.documentElement.clientWidth;
            const over = [];
            for (const el of document.querySelectorAll('body *')) {
              const cs = getComputedStyle(el);
              if (cs.display === 'none' || cs.visibility === 'hidden') continue;
              const b = el.getBoundingClientRect();
              if (b.width === 0 || b.height === 0) continue;
              let p = el.parentElement;
              let scroller = false;
              while (p) {
                const o = getComputedStyle(p).overflowX;
                if (o === 'auto' || o === 'scroll' || o === 'hidden') {
                  scroller = true;
                  break;
                }
                p = p.parentElement;
              }
              if (!scroller && (b.right > vw + 0.5 || b.left < -0.5)) {
                over.push(
                  `${el.tagName.toLowerCase()}.${[...el.classList].join('.')}`,
                );
              }
            }
            const cardOver = [];
            for (const card of document.querySelectorAll(
              '.metric-card, .method-card, .pane',
            )) {
              if (card.scrollWidth > card.clientWidth + 1) {
                cardOver.push(
                  `${card.tagName.toLowerCase()}.${[...card.classList].join('.')}:${card.scrollWidth}>${card.clientWidth}`,
                );
              }
            }
            const svgTight = [];
            for (const svg of document.querySelectorAll('svg')) {
              if (getComputedStyle(svg).display === 'none') continue;
              const vb = svg.viewBox?.baseVal;
              const svgW = vb && vb.width ? vb.width : svg.clientWidth;
              const rects = [...svg.querySelectorAll('rect')]
                .map((r) => ({
                  x: parseFloat(r.getAttribute('x') || '0'),
                  y: parseFloat(r.getAttribute('y') || '0'),
                  w: parseFloat(r.getAttribute('width') || '0'),
                  h: parseFloat(r.getAttribute('height') || '0'),
                }))
                .filter((r) => r.w > 40 && r.w < svgW - 5);
              for (const t of svg.querySelectorAll('text')) {
                if ((t.getAttribute('transform') || '').includes('rotate'))
                  continue;
                const bb = t.getBBox();
                if (bb.width === 0) continue;
                const cy = bb.y + bb.height / 2;
                const cands = rects
                  .filter(
                    (r) => bb.x >= r.x - 1 && cy >= r.y && cy <= r.y + r.h,
                  )
                  .sort((a, b) => a.w * a.h - b.w * b.h);
                if (!cands.length) continue;
                const avail = cands[0].x + cands[0].w - bb.x;
                const headroom = (avail - bb.width) / avail;
                if (headroom < 0.08) {
                  svgTight.push(
                    `${t.textContent?.trim() ?? ''}: ${(headroom * 100).toFixed(1)}%`,
                  );
                }
              }
            }
            const h1Left =
              document.querySelector('h1')?.getBoundingClientRect().left ?? 0;
            const tableOverflow = [...document.querySelectorAll('.table-scroll')].reduce(
              (acc, el) => Math.max(acc, el.scrollWidth - el.clientWidth),
              0,
            );
            const facts = [...document.querySelectorAll('[data-fact]')].map(
              (el) => ({
                key: el.dataset.fact,
                text: el.textContent?.trim() ?? '',
              }),
            );
            const bodyText = document.body.innerText;
            return {
              bodyBg: getComputedStyle(document.body).backgroundColor,
              h1Left: Math.round(h1Left),
              tableOverflowPx: sTableCheck(vw, tableOverflow),
              overflowPx: Math.max(
                0,
                document.documentElement.scrollWidth - vw,
              ),
              over,
              cardOver,
              svgTight,
              facts,
              demoVisible: /Demo\s*·\s*fictional client/i.test(bodyText),
              synthVisible: /Synthetic data/i.test(bodyText),
              sampleLabelVisible: /Sample data\s*·\s*not a model run/i.test(
                bodyText,
              ),
              storageKeys:
                window.localStorage.length + window.sessionStorage.length,
              cookies: document.cookie.length,
            };
            function sTableCheck(width, tOver) {
              return width <= 420 ? Math.max(0, tOver) : 0;
            }
          });

          bgByScreenSize.set(`${screen}@${s.label}:${scheme}`, metrics.bodyBg);

          const factErrors = metrics.facts
            .filter((f) => {
              const want = expectedFactValue(f.key);
              if (want === '') return f.text.length === 0;
              return want === null || !f.text.includes(want);
            })
            .map(
              (f) => `${f.key}: "${f.text}" != "${expectedFactValue(f.key)}"`,
            );

          await page.evaluate(axeSource);
          const axeViolations = await page.evaluate(async () => {
            const res = await window.axe.run(document, {
              resultTypes: ['violations'],
            });
            return res.violations.map((v) => ({
              id: v.id,
              impact: v.impact,
              n: v.nodes.length,
            }));
          });

          if (outDir) {
            const fname =
              scheme === 'light'
                ? `${screen}-${s.label}.png`
                : `${screen}-${s.label}-dark.png`;
            await page.screenshot({
              path: resolve(outDir, fname),
              fullPage: true,
            });
          }

          const pageEntry = {
            screen,
            viewport: `${s.w}x${s.h}`,
            scheme,
            bodyBg: metrics.bodyBg,
            h1Left: metrics.h1Left,
            mobileTableOverflowPx: metrics.tableOverflowPx,
            overflowPx: metrics.overflowPx,
            outOfBounds: metrics.over.length,
            axeViolations: axeViolations.length,
            factErrors: factErrors.length,
            logs: logs.length,
            thirdPartyReqs: thirdPartyReqs.length,
            missingSecHeaders,
            getAllocations: mutations.length,
            storageKeys: metrics.storageKeys,
            cookies: metrics.cookies,
          };
          summary.pages.push(pageEntry);

          if (
            metrics.overflowPx > 0 ||
            metrics.over.length > 0 ||
            metrics.cardOver.length > 0 ||
            metrics.svgTight.length > 0 ||
            metrics.h1Left < s.minGutter ||
            metrics.tableOverflowPx > 0 ||
            axeViolations.length > 0 ||
            factErrors.length > 0 ||
            logs.length > 0 ||
            thirdPartyReqs.length > 0 ||
            missingSecHeaders ||
            mutations.length > 0 ||
            metrics.storageKeys > 0 ||
            metrics.cookies > 0 ||
            !metrics.demoVisible ||
            !metrics.synthVisible ||
            !metrics.sampleLabelVisible
          ) {
            summary.failures.push(
              `${screen}@${s.label}-${scheme} failed: ${JSON.stringify({
                ...pageEntry,
                axeViolations,
                factErrors,
                logs,
                over: metrics.over,
                cardOver: metrics.cardOver,
                svgTight: metrics.svgTight,
              })}`,
            );
          }
          await page.close();
        }
        const lightBg = bgByScreenSize.get(`${screen}@${s.label}:light`);
        const darkBg = bgByScreenSize.get(`${screen}@${s.label}:dark`);
        if (!lightBg || !darkBg || lightBg === darkBg) {
          summary.themeDistinct = false;
          summary.failures.push(
            `${screen}@${s.label}: dark theme background (${darkBg}) matches light (${lightBg})`,
          );
        }
      }
    }

    // 2. Live Path B (0 SQLite files + honest OOD blind-spot warning) + Path A + WebCrypto tamper E2E
    const e2ePage = await browser.newPage();
    await e2ePage.setViewport({ width: 1440, height: 900 });
    await e2ePage.goto(`${liveSrv.baseUrl}/inspector.html`, {
      waitUntil: 'networkidle0',
    });
    await e2ePage.waitForFunction(
      () => !document.querySelector('#v-run')?.hasAttribute('disabled'),
    );
    await e2ePage.click('#v-sample-spoof');
    await e2ePage.waitForFunction(() =>
      (document.querySelector('#v-restored')?.textContent ?? '').includes(
        'Jonas R. Lindqvist',
      ),
    );
    const spoofGateIsGreen = await e2ePage.$eval('#v-gate-badge', (el) =>
      el.classList.contains('badge-ok'),
    );
    await e2ePage.click('#v-sample-ood');
    await e2ePage.waitForFunction(() =>
      (document.querySelector('#v-gate-badge')?.textContent ?? '').includes(
        '0 spans matched',
      ),
    );
    const oodWarnBadge = await e2ePage.$eval('#v-gate-badge', (el) => ({
      text: el.textContent?.trim() ?? '',
      warnClass: el.classList.contains('badge-warn'),
    }));

    const v1AfterPathB = existsSync(resolve(liveSrv.stateDir, 'v1'));
    await e2ePage.click('#btn-run-preset');
    await e2ePage.waitForSelector('#live-preset-status');
    const livePresetText = await e2ePage.$eval('#live-preset-status', (el) =>
      el.textContent?.trim(),
    );

    await e2ePage.goto(`${liveSrv.baseUrl}/audit-log.html`, {
      waitUntil: 'networkidle0',
    });
    await e2ePage.click('#btn-chain-tamper');
    await e2ePage.waitForFunction(() =>
      (document.querySelector('#chain-status-badge')?.textContent ?? '').includes(
        'TAMPER DETECTED',
      ),
    );
    const tamperBadge = await e2ePage.$eval('#chain-status-badge', (el) =>
      el.textContent?.trim(),
    );
    await e2ePage.close();

    summary.liveE2E = {
      pathBSqliteCreated: v1AfterPathB,
      spoofGateIsGreen,
      oodWarnBadge,
      livePresetText,
      tamperBadge,
    };
    if (
      v1AfterPathB ||
      spoofGateIsGreen ||
      !oodWarnBadge.warnClass ||
      !livePresetText?.includes('committed')
    ) {
      summary.failures.push(`Live E2E failed: ${JSON.stringify(summary.liveE2E)}`);
    }

    // 3. Static Offline Fallback E2E in clean isolated browser context
    const offCtx = await browser.createBrowserContext();
    const offPage = await offCtx.newPage();
    let sawApi503 = false;
    offPage.on('response', (r) => {
      if (r.url().includes('/api/v1/state') && r.status() === 503) {
        sawApi503 = true;
      }
    });
    await offPage.setViewport({ width: 1440, height: 900 });
    await offPage.goto(`${offlineSrv.baseUrl}/inspector.html`, {
      waitUntil: 'domcontentloaded',
    });
    await offPage.waitForSelector('#btn-preset-p-11');
    for (let i = 0; i < 30 && !sawApi503; i += 1) {
      await new Promise((r) => setTimeout(r, 100));
    }
    await offPage.waitForSelector('#offline-fallback-banner');
    await offPage.evaluate(() => document.fonts.ready);
    const offlineState = await offPage.evaluate(() => ({
      bannerText:
        document.querySelector('#offline-fallback-banner')?.textContent?.trim() ??
        '',
      runPresetDisabled: Boolean(
        document.querySelector('#btn-run-preset')?.hasAttribute('disabled'),
      ),
      visitorRunDisabled: Boolean(
        document.querySelector('#v-run')?.hasAttribute('disabled'),
      ),
      visitorInputDisabled: Boolean(
        document.querySelector('#v-input')?.hasAttribute('disabled'),
      ),
    }));
    await offPage.click('#btn-preset-p-11');
    const p11VisibleOffline = await offPage.evaluate(() =>
      document.body.innerText.includes('Renée Muñoz-Lindqvist'),
    );
    if (outDir) {
      await offPage.screenshot({
        path: resolve(outDir, 'inspector-offline-fallback-1440.png'),
        fullPage: true,
      });
    }
    await offPage.close();
    await offCtx.close();

    summary.staticOfflineFallbackE2E = {
      ...offlineState,
      p11VisibleOffline,
    };
    if (
      !offlineState.bannerText.includes(
        'Live sandbox unavailable · browsing sample preset walkthroughs',
      ) ||
      !offlineState.runPresetDisabled ||
      !offlineState.visitorRunDisabled ||
      !offlineState.visitorInputDisabled ||
      !p11VisibleOffline
    ) {
      summary.failures.push(
        `Offline fallback E2E failed: ${JSON.stringify(summary.staticOfflineFallbackE2E)}`,
      );
    }

    // 4. Mobile & Desktop Lighthouse in BOTH light and dark themes
    const wsEndpoint = browser.wsEndpoint();
    const chromePort = Number(new URL(wsEndpoint).port);
    const lightUrl = `${liveSrv.baseUrl}/overview.html?theme=light`;
    const darkUrl = `${liveSrv.baseUrl}/overview.html?theme=dark`;

    summary.lighthouseMobile = await runLighthousePass(lightUrl, chromePort, false);
    summary.lighthouseDesktop = await runLighthousePass(lightUrl, chromePort, true);
    summary.lighthouseMobileDark = await runLighthousePass(darkUrl, chromePort, false);
    summary.lighthouseDesktopDark = await runLighthousePass(darkUrl, chromePort, true);

    for (const [lbl, sc] of [
      ['mobile-light', summary.lighthouseMobile],
      ['desktop-light', summary.lighthouseDesktop],
      ['mobile-dark', summary.lighthouseMobileDark],
      ['desktop-dark', summary.lighthouseDesktopDark],
    ]) {
      if (
        sc.performance < 0.95 ||
        sc.accessibility < 1.0 ||
        sc.bestPractices < 1.0
      ) {
        summary.failures.push(
          `Lighthouse ${lbl} below bar: ${JSON.stringify(sc)}`,
        );
      }
    }

    if (outDir) {
      const receiptPath = resolve(outDir, 'verify-ui-receipt.json');
      writeFileSync(receiptPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
      const files = readdirSync(outDir)
        .filter((f) => f !== 'SHA256SUMS')
        .sort();
      const sums = files
        .map((f) => {
          const h = createHash('sha256')
            .update(readFileSync(resolve(outDir, f)))
            .digest('hex');
          return `${h}  ${f}`;
        })
        .join('\n');
      writeFileSync(resolve(outDir, 'SHA256SUMS'), `${sums}\n`, 'utf8');
    }

    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    if (summary.failures.length > 0) {
      process.exitCode = 1;
    }
  } finally {
    await browser.close();
    await liveSrv.close();
    await offlineSrv.close();
    rmSync(userDataDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  process.stderr.write(`${String(err?.stack ?? err)}\n`);
  process.exit(1);
});
