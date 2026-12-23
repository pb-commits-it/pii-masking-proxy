import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { resolve } from 'node:path';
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
    'corpus.pass_bar': 'Zero raw identifiers cross the model boundary',
    'corpus.custom_ceiling': '2,048 bytes (2 KiB)',
    'recording.profile': 'llm.chat.v1',
    'recording.model': 'Qwen3-8B',
    'recording.hardware': 'one 12 GB RTX 5070',
    'bundle.schema': latestDoc.schema,
    'bench.leak_count': '0 / 400 outbound leaks',
    'bench.micro_pr': `P ${pPct} · R ${rPct}`,
    'bench.roundtrip': '400 / 400 (100.0%)',
  };
  if (factKey.startsWith('entity.')) {
    return `[${factKey.slice('entity.'.length)}_01]`;
  }
  if (factKey.startsWith('strata.')) {
    return '';
  }
  return map[factKey] ?? null;
}

async function run() {
  if (!existsSync(resolve(distDir, 'overview.html'))) {
    throw new Error('dist/overview.html missing; run `npm run build` first.');
  }
  const outArg = process.argv[2] ?? process.env.UI_EVIDENCE_DIR ?? null;
  const outDir = outArg ? resolve(outArg) : null;
  if (outDir) mkdirSync(outDir, { recursive: true });

  const liveSrv = await startLiveLoopbackServer(rootDir, distDir);
  const offlineSrv = await startOfflineStaticServer(distDir);
  const browser = await puppeteer.launch({
    executablePath: findChromeExecutable(),
    headless: true,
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
    liveE2E: null,
    staticOfflineFallbackE2E: null,
    lighthouseMobile: null,
    lighthouseDesktop: null,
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
    // 0. No-JS SSR prerender check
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

    // 1. All 4 screens at 1440x900 and 390x844 on live loopback
    const screens = ['overview', 'inspector', 'audit-log', 'method'];
    const sizes = [
      { label: '1440', w: 1440, h: 900, dpr: 1, mobile: false },
      { label: '390', w: 390, h: 844, dpr: 2, mobile: true },
    ];
    for (const screen of screens) {
      for (const s of sizes) {
        const page = await browser.newPage();
        const logs = [];
        const mutations = [];
        page.on('console', (m) => {
          if (m.type() === 'error') logs.push(`console: ${m.text()}`);
        });
        page.on('pageerror', (e) => logs.push(`pageerror: ${e.message}`));
        page.on('request', (req) => {
          if (req.method() !== 'GET')
            mutations.push(`${req.method()} ${req.url()}`);
        });
        page.on('response', (res) => {
          if (res.status() >= 400 && !res.url().endsWith('/favicon.ico')) {
            logs.push(`http ${res.status()}: ${res.url()}`);
          }
        });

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
          const facts = [...document.querySelectorAll('[data-fact]')].map(
            (el) => ({
              key: el.dataset.fact,
              text: el.textContent?.trim() ?? '',
            }),
          );
          const bodyText = document.body.innerText;
          return {
            overflowPx: Math.max(
              0,
              document.documentElement.scrollWidth - vw,
            ),
            over,
            facts,
            plates: document.querySelectorAll('.plate').length,
            demoVisible: /Demo\s*·\s*fictional client/i.test(bodyText),
            synthVisible: /Synthetic data/i.test(bodyText),
            sampleLabelVisible: /Sample data\s*·\s*not a model run/i.test(
              bodyText,
            ),
            storageKeys:
              window.localStorage.length + window.sessionStorage.length,
            cookies: document.cookie.length,
          };
        });

        const factErrors = metrics.facts
          .filter((f) => {
            const want = expectedFactValue(f.key);
            if (want === '') return f.text.length === 0;
            return want === null || !f.text.includes(want);
          })
          .map(
            (f) => `${f.key}: "${f.text}" != "${expectedFactValue(f.key)}"`,
          );

        await page.addScriptTag({ content: axeSource });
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
          await page.screenshot({
            path: resolve(outDir, `${screen}-${s.label}.png`),
            fullPage: true,
          });
        }

        const pageEntry = {
          screen,
          viewport: `${s.w}x${s.h}`,
          overflowPx: metrics.overflowPx,
          outOfBounds: metrics.over.length,
          axeViolations: axeViolations.length,
          factErrors: factErrors.length,
          logs: logs.length,
          getAllocations: mutations.length,
          storageKeys: metrics.storageKeys,
          cookies: metrics.cookies,
          demoVisible: metrics.demoVisible,
          synthVisible: metrics.synthVisible,
          sampleLabelVisible: metrics.sampleLabelVisible,
        };
        summary.pages.push(pageEntry);

        if (
          metrics.overflowPx > 0 ||
          metrics.over.length > 0 ||
          axeViolations.length > 0 ||
          factErrors.length > 0 ||
          logs.length > 0 ||
          mutations.length > 0 ||
          metrics.storageKeys > 0 ||
          metrics.cookies > 0 ||
          !metrics.demoVisible ||
          !metrics.synthVisible ||
          !metrics.sampleLabelVisible
        ) {
          summary.failures.push(
            `${screen}@${s.label} failed: ${JSON.stringify({
              ...pageEntry,
              axeViolations,
              factErrors,
              logs,
              over: metrics.over,
            })}`,
          );
        }
        await page.close();
      }
    }

    // 2. Live Path B (0 SQLite files) + Path A + WebCrypto tamper E2E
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
      livePresetText,
      tamperBadge,
    };
    if (v1AfterPathB || !livePresetText?.includes('committed')) {
      summary.failures.push(`Live E2E failed: ${JSON.stringify(summary.liveE2E)}`);
    }

    // 3. Static Offline Fallback E2E (ADR 010 §1) in clean isolated browser context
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

    // 4. Mobile & Desktop Lighthouse (>= 0.95 perf, 1.00 a11y, 1.00 best-practices)
    const wsEndpoint = browser.wsEndpoint();
    const chromePort = Number(new URL(wsEndpoint).port);
    const targetUrl = `${liveSrv.baseUrl}/overview.html`;

    const lhMobileRes = await lighthouse(targetUrl, {
      port: chromePort,
      output: 'json',
      logLevel: 'error',
      onlyCategories: ['performance', 'accessibility', 'best-practices'],
    });
    const mCats = lhMobileRes.lhr.categories;
    summary.lighthouseMobile = {
      performance: mCats.performance.score,
      accessibility: mCats.accessibility.score,
      bestPractices: mCats['best-practices'].score,
      lcpMs: Math.round(
        lhMobileRes.lhr.audits['largest-contentful-paint']?.numericValue ?? 0,
      ),
      cls: lhMobileRes.lhr.audits['cumulative-layout-shift']?.numericValue ?? 0,
    };

    const lhDeskRes = await lighthouse(
      targetUrl,
      {
        port: chromePort,
        output: 'json',
        logLevel: 'error',
        onlyCategories: ['performance', 'accessibility', 'best-practices'],
      },
      desktopConfig,
    );
    const dCats = lhDeskRes.lhr.categories;
    summary.lighthouseDesktop = {
      performance: dCats.performance.score,
      accessibility: dCats.accessibility.score,
      bestPractices: dCats['best-practices'].score,
      lcpMs: Math.round(
        lhDeskRes.lhr.audits['largest-contentful-paint']?.numericValue ?? 0,
      ),
      cls: lhDeskRes.lhr.audits['cumulative-layout-shift']?.numericValue ?? 0,
    };

    for (const [lbl, sc] of [
      ['mobile', summary.lighthouseMobile],
      ['desktop', summary.lighthouseDesktop],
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
    await offlineSrv.close();
    await liveSrv.close();
  }
}

run().catch((err) => {
  process.stderr.write(`${String(err?.stack ?? err)}\n`);
  process.exit(1);
});
