import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, resolve, sep } from 'node:path';
import { Readable } from 'node:stream';

const port = Number(process.env.PORT ?? 8080);
const gateway = process.env.GATEWAY_URL ?? 'http://127.0.0.1:4320';
const reviewerKey = process.env.WEB_REVIEWER_KEY;
const adminKey = process.env.WEB_ADMIN_KEY;
const root = resolve(process.env.WEB_ROOT ?? new URL('./dist', import.meta.url).pathname);
const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
const policyPaths = new Set(['/v1/policies/active']);

function headers(res) {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('content-security-policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  if (process.env.NODE_ENV === 'production') res.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
}

const server = createServer(async (req, res) => {
  headers(res);
  const requestUrl = new URL(req.url ?? '/', 'http://localhost');
  if (requestUrl.pathname.startsWith('/v1/')) {
    const isPublicAudit = requestUrl.pathname === '/v1/audit/verify' && requestUrl.searchParams.get('demo') === '1';
    const secret = req.method === 'PUT' && policyPaths.has(requestUrl.pathname) || /\/halt$/.test(requestUrl.pathname) ? adminKey : reviewerKey;
    if (!isPublicAudit && !secret) { res.writeHead(503, { 'content-type': 'application/json' }); res.end('{"error":"server_credentials_unconfigured"}'); return; }
    try {
      const upstream = await fetch(new URL(req.url ?? '/', gateway), {
        method: req.method,
        headers: { 'content-type': req.headers['content-type'] ?? 'application/json', ...(secret ? { authorization: `Bearer ${secret}` } : {}), ...(req.headers['idempotency-key'] ? { 'idempotency-key': req.headers['idempotency-key'] } : {}) },
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : Readable.toWeb(req),
        // @ts-expect-error Node fetch supports duplex for request streams.
        duplex: req.method === 'GET' || req.method === 'HEAD' ? undefined : 'half',
      });
      res.writeHead(upstream.status, Object.fromEntries(upstream.headers.entries()));
      if (!upstream.body) { res.end(); return; }
      Readable.fromWeb(upstream.body).pipe(res);
    } catch {
      if (!res.headersSent) { res.writeHead(502, { 'content-type': 'application/json' }); res.end('{"error":"gateway_unavailable"}'); }
      else res.destroy();
    }
    return;
  }
  let target = resolve(root, `.${decodeURIComponent(requestUrl.pathname)}`);
  if (!target.startsWith(root + sep) && target !== root) { res.writeHead(404); res.end(); return; }
  try {
    const info = await stat(target);
    if (info.isDirectory()) target = resolve(target, 'index.html');
    const content = await readFile(target);
    res.writeHead(200, { 'content-type': mime[extname(target)] ?? 'application/octet-stream', 'cache-control': extname(target) === '.html' ? 'no-cache' : 'public, max-age=3600' });
    res.end(content);
  } catch {
    try {
      const content = await readFile(resolve(root, 'index.html'));
      res.writeHead(200, { 'content-type': mime['.html'], 'cache-control': 'no-cache' }); res.end(content);
    } catch { res.writeHead(503, { 'content-type': 'text/plain' }); res.end('Web assets not built'); }
  }
});
server.listen(port, '0.0.0.0');
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => server.close(() => process.exit(0)));
