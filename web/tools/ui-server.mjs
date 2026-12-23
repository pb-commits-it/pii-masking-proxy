import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { extname, join, resolve } from 'node:path';

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.sse': 'text/event-stream; charset=utf-8',
};

export function findFreeLoopbackPort() {
  return new Promise((res, rej) => {
    const srv = createNetServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? rej(err) : res(port)));
    });
    srv.on('error', rej);
  });
}

export async function startLiveLoopbackServer(rootDir, distDir) {
  const port = await findFreeLoopbackPort();
  const stateDir = mkdtempSync(join(tmpdir(), 'p06-ui-live-'));
  const pyBin = existsSync(resolve(rootDir, '.venv/bin/python'))
    ? resolve(rootDir, '.venv/bin/python')
    : 'python3';
  const origin = `http://127.0.0.1:${port}`;
  const proc = spawn(
    pyBin,
    [
      '-m',
      'pii_proxy.serve',
      '--state-dir',
      stateDir,
      '--listen',
      `127.0.0.1:${port}`,
      '--origin',
      origin,
      '--standalone-session',
      '--web-dir',
      distDir,
      '--bundles-dir',
      resolve(rootDir, 'bundles'),
    ],
    { cwd: rootDir, stdio: 'ignore' },
  );

  let ready = false;
  for (let i = 0; i < 250; i += 1) {
    try {
      const r = await fetch(`${origin}/healthz`);
      if (r.ok) {
        ready = true;
        break;
      }
    } catch {
      // retry until listening
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  if (!ready) {
    proc.kill('SIGTERM');
    rmSync(stateDir, { recursive: true, force: true });
    throw new Error('Live Python loopback server failed to start');
  }

  return {
    baseUrl: `${origin}/claims/pii-masking-proxy`,
    origin,
    stateDir,
    close: async () => {
      proc.kill('SIGTERM');
      await new Promise((res) => proc.once('exit', res));
      rmSync(stateDir, { recursive: true, force: true });
    },
  };
}

export function startOfflineStaticServer(distDir) {
  return new Promise((res, rej) => {
    const rootResolved = resolve(distDir);
    const server = createServer((req, reply) => {
      req.resume();
      const urlPath = (req.url ?? '/').split('?')[0];
      if (urlPath === '/favicon.ico') {
        reply.writeHead(204);
        reply.end();
        return;
      }
      if (urlPath.startsWith('/claims/pii-masking-proxy/api/')) {
        reply.writeHead(503, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        reply.end(JSON.stringify({ error: 'sandbox_unavailable' }));
        return;
      }
      const prefix = '/claims/pii-masking-proxy/';
      const rel = urlPath.startsWith(prefix)
        ? urlPath.slice(prefix.length) || 'overview.html'
        : urlPath.replace(/^\//, '') || 'overview.html';
      const target = resolve(rootResolved, rel);
      if (
        !target.startsWith(rootResolved) ||
        !existsSync(target) ||
        !statSync(target).isFile()
      ) {
        reply.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        reply.end('Not found');
        return;
      }
      const mime = MIME_MAP[extname(target)] ?? 'application/octet-stream';
      reply.writeHead(200, { 'Content-Type': mime });
      reply.end(readFileSync(target));
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      res({
        baseUrl: `http://127.0.0.1:${port}/claims/pii-masking-proxy`,
        close: () =>
          new Promise((r) => {
            server.closeAllConnections?.();
            server.close(() => r());
          }),
      });
    });
    server.on('error', rej);
  });
}
