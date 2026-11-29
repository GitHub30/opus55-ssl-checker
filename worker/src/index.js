import { connect } from 'cloudflare:sockets';
import { checkHost } from './check.js';
import { normalizeTarget } from './target.js';

const ALLOWED_ORIGINS = [
  /^https:\/\/github30\.github\.io$/i,
  /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/,
];

function cors(req) {
  const origin = req.headers.get('origin');
  const h = {
    'access-control-allow-methods': 'GET, OPTIONS',
    'access-control-max-age': '86400',
    vary: 'Origin',
  };
  if (origin && ALLOWED_ORIGINS.some((r) => r.test(origin))) h['access-control-allow-origin'] = origin;
  return h;
}

function json(req, status, data, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...cors(req),
      ...extra,
    },
  });
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(req) });
    if (req.method !== 'GET') return json(req, 405, { error: 'method_not_allowed' });

    if (url.pathname === '/' || url.pathname === '/health') {
      return json(req, 200, { ok: true, service: 'ssl-checker-api', usage: '/check?host=example.com' });
    }
    if (url.pathname !== '/check') return json(req, 404, { error: 'not_found' });

    const target = normalizeTarget(url.searchParams.get('host') || '');
    if (!target) return json(req, 400, { error: 'invalid_host' });

    if (env.RL) {
      let ip = req.headers.get('cf-connecting-ip') || 'anon';
      if (ip.includes(':')) ip = ip.split(':').slice(0, 4).join(':') + '::/64'; // IPv6 clients rotate within a /64
      try {
        const { success } = await env.RL.limit({ key: ip });
        if (!success) return json(req, 429, { error: 'rate_limited' }, { 'retry-after': '60' });
      } catch { /* limiter unavailable: fail open */ }
    }

    try {
      const result = await checkHost(target, { connect });
      return json(req, 200, result);
    } catch (e) {
      return json(req, 500, { error: 'internal', detail: String(e && e.message || e).slice(0, 200) });
    }
  },
};
