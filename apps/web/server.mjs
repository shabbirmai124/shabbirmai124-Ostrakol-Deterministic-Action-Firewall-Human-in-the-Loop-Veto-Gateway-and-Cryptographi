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
const gatewayOrigin = new URL(gateway).origin;
const SAFE_UPSTREAM_HEADERS = new Set(['content-type', 'cache-control', 'retry-after', 'x-content-type-options']);
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function headers(res) {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('cross-origin-resource-policy', 'same-origin');
  res.setHeader('content-security-policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  if (process.env.NODE_ENV === 'production') res.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
}

function isSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const parsedOrigin = new URL(origin);
    const expectedHost = (req.headers['x-forwarded-host']?.toString().split(',')[0]?.trim()) || req.headers.host || '';
    return Boolean(expectedHost) && parsedOrigin.host === expectedHost;
  } catch {
    return false;
  }
}

const server = createServer(async (req, res) => {
  headers(res);
  const rawUrl = req.url ?? '/';
  if (!rawUrl.startsWith('/') || rawUrl.startsWith('//') || rawUrl.includes('\\')) {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end('{"error":"invalid_request_path"}');
    return;
  }
  let requestUrl;
  try {
    requestUrl = new URL(rawUrl, 'http://localhost');
  } catch {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end('{"error":"invalid_request_url"}');
    return;
  }
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(requestUrl.pathname);
  } catch {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end('{"error":"malformed_path_encoding"}');
    return;
  }
  if (decodedPath.includes('..') || decodedPath.includes('\\') || decodedPath.includes('\0')) {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end('{"error":"invalid_request_path"}');
    return;
  }
  if (requestUrl.pathname.startsWith('/v1/')) {
    if (MUTATING_METHODS.has(req.method ?? 'GET') && !isSameOrigin(req)) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"error":"cross_origin_forbidden"}');
      return;
    }
    const isPublicAudit = requestUrl.pathname === '/v1/audit/verify' && requestUrl.searchParams.get('demo') === '1';
    const isAdminRoute = (req.method === 'PUT' && policyPaths.has(requestUrl.pathname)) || /\/halt\/?$/.test(requestUrl.pathname);
    const secret = isAdminRoute ? adminKey : reviewerKey;
    if (!isPublicAudit && !secret) { res.writeHead(503, { 'content-type': 'application/json' }); res.end('{"error":"server_credentials_unconfigured"}'); return; }
    const upstreamUrl = new URL(`${requestUrl.pathname}${requestUrl.search}`, gateway);
    if (upstreamUrl.origin !== gatewayOrigin) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end('{"error":"invalid_upstream_target"}');
      return;
    }
    try {
      const upstream = await fetch(upstreamUrl, {
        method: req.method,
        redirect: 'manual',
        headers: {
          'content-type': req.headers['content-type'] ?? 'application/json',
          ...(secret ? { authorization: `Bearer ${secret}` } : {}),
          ...(req.headers['idempotency-key'] ? { 'idempotency-key': req.headers['idempotency-key'] } : {}),
        },
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : Readable.toWeb(req),
        // @ts-expect-error Node fetch supports duplex for request streams.
        duplex: req.method === 'GET' || req.method === 'HEAD' ? undefined : 'half',
      });
      const forwardHeaders = {};
      for (const [key, value] of upstream.headers.entries()) {
        if (SAFE_UPSTREAM_HEADERS.has(key.toLowerCase())) forwardHeaders[key] = value;
      }
      res.writeHead(upstream.status, forwardHeaders);
      if (!upstream.body) { res.end(); return; }
      Readable.fromWeb(upstream.body).pipe(res);
    } catch {
      if (!res.headersSent) { res.writeHead(502, { 'content-type': 'application/json' }); res.end('{"error":"gateway_unavailable"}'); }
      else res.destroy();
    }
    return;
  }
  let target = resolve(root, `.${decodedPath}`);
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
