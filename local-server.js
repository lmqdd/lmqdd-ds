// 本地预览服务器：直接复用 Netlify Edge Function 的同一份逻辑（api.js）
// 用途：127.0.0.1 上验证功能，不占用 Netlify 部署额度
//
// 启动：node local-server.js
// 打开：http://127.0.0.1:8788

const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = Number(process.env.PORT) || 8788;
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');

// 本地密钥：优先环境变量，其次 local.env 文件（仅本机，不要发布）
let apiKey = process.env.GINKA_API_KEY || '';
try {
  const envFile = path.join(ROOT, 'local.env');
  if (!apiKey && fs.existsSync(envFile)) {
    for (const line of fs.readFileSync(envFile, 'utf8').split('\n')) {
      const m = line.match(/^GINKA_API_KEY=(.*)$/);
      if (m) apiKey = m[1].trim();
    }
  }
} catch (e) {}

if (!apiKey) {
  console.error('缺少 GINKA_API_KEY（环境变量或 local.env）');
  process.exit(1);
}

process.env.GINKA_API_KEY = apiKey;
process.env.UPSTREAM = process.env.UPSTREAM || 'https://api.ginka.cloud';

// 让 Edge Function 的 envGet 走 process.env
globalThis.Netlify = { env: { get: (k) => process.env[k] || '' } };

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
};

function serveStatic(reqUrl) {
  let rel = reqUrl.pathname;
  if (rel === '/' || rel === '') rel = '/index.html';
  try {
    rel = decodeURIComponent(rel);
  } catch (e) {
    return new Response('bad path', { status: 400 });
  }
  const abs = path.join(PUBLIC_DIR, rel.replace(/^\//, ''));
  if (!abs.startsWith(PUBLIC_DIR)) return new Response('forbidden', { status: 403 });
  if (!fs.existsSync(abs) || fs.statSync(abs).isDirectory()) {
    return new Response('not found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
  const body = fs.readFileSync(abs);
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': MIME[path.extname(abs).toLowerCase()] || 'application/octet-stream',
      'Cache-Control': 'no-cache',
    },
  });
}

(async () => {
  const mod = await import('./netlify/edge-functions/api.js');

  const server = http.createServer(async (req, res) => {
    const url = 'http://127.0.0.1:' + PORT + (req.url || '/');

    let body = undefined;
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      body = Buffer.concat(chunks);
    }

    const request = new Request(url, {
      method: req.method,
      headers: req.headers,
      body,
      duplex: 'half',
    });

    let responded = false;
    const context = {
      next: async () => {
        responded = true;
        return serveStatic(new URL(url));
      },
    };

    try {
      const response = await mod.default(request, context);
      if (!response) {
        res.writeHead(500);
        res.end('no response');
        return;
      }
      const headers = {};
      response.headers.forEach((v, k) => { headers[k] = v; });
      res.writeHead(response.status, headers);
      if (response.body) {
        const reader = response.body.getReader();
        const pump = async () => {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            res.write(value);
          }
          res.end();
        };
        pump().catch(() => { try { res.destroy(); } catch (e) {} });
      } else {
        res.end();
      }
    } catch (e) {
      console.error('[local] 处理失败:', e && e.message);
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      }
      res.end('500 ' + (e && e.message));
    }
  });

  server.listen(PORT, '127.0.0.1', () => {
    console.log('[local] http://127.0.0.1:' + PORT);
  });
})();
