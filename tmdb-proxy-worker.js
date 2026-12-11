// Screenroom TMDB proxy for Cloudflare Workers (free plan is enough).
// Secrets to create in Cloudflare (Worker > Settings > Variables and Secrets):
//   TMDB_KEY       your TMDB API key
//   ACCESS_SECRET  the secret shown by Screenroom when you create your owner key file
//                  (Settings > Account & data > Owner key). Invites are signed with it.
//   REVOKED        (optional) ids of invites you want to cancel, comma separated
//   ACCESS_CODES   (optional) plain codes, comma separated, if you also want simple codes
const ALLOW = ['https://coolr2loulou-source.github.io', 'http://localhost', 'http://127.0.0.1'];
const OK = /^\/3\/(movie|tv|search|trending|discover|genre|person|collection|find|configuration)(\/|$)/;

const b64d = s => { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };

async function allowed(code, env) {
  if (!code) return false;
  const codes = String(env.ACCESS_CODES || '').split(',').map(s => s.trim()).filter(Boolean);
  if (codes.includes(code)) return true;
  if (!env.ACCESS_SECRET) return false;
  const p = code.split('.');
  if (p.length !== 3 || p[0] !== 'v1') return false;
  try {
    const key = await crypto.subtle.importKey('raw', b64d(env.ACCESS_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    if (!(await crypto.subtle.verify('HMAC', key, b64d(p[2]), new TextEncoder().encode('v1.' + p[1])))) return false;
    const pl = JSON.parse(new TextDecoder().decode(b64d(p[1])));
    if (pl.e && pl.e * 1000 < Date.now()) return false;
    const revoked = String(env.REVOKED || '').split(',').map(s => s.trim()).filter(Boolean);
    return !revoked.includes(pl.i);
  } catch (e) { return false; }
}

export default {
  async fetch(req, env, ctx) {
    const origin = req.headers.get('Origin') || '';
    const originOk = !origin || ALLOW.some(a => origin === a || origin.startsWith(a + ':'));
    const cors = {
      'Access-Control-Allow-Origin': origin && originOk ? origin : ALLOW[0],
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': '*',
      'Vary': 'Origin'
    };
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (req.method !== 'GET' || !originOk) return new Response('Forbidden', { status: 403, headers: cors });
    if (!env.TMDB_KEY || !(env.ACCESS_SECRET || env.ACCESS_CODES)) return new Response('Server not configured (TMDB_KEY and ACCESS_SECRET)', { status: 500, headers: cors });

    const u = new URL(req.url);
    if (!(await allowed(u.searchParams.get('sr') || '', env))) return new Response('Access code required', { status: 401, headers: cors });
    if (!OK.test(u.pathname)) return new Response('Not found', { status: 404, headers: cors });
    u.searchParams.delete('sr'); u.searchParams.delete('api_key');
    const qs = u.searchParams.toString();

    const cache = caches.default;
    const cacheKey = new Request('https://cache.local' + u.pathname + '?' + qs);
    const hit = await cache.match(cacheKey);
    if (hit) { const r = new Response(hit.body, hit); Object.entries(cors).forEach(([k, v]) => r.headers.set(k, v)); return r; }

    const res = await fetch('https://api.themoviedb.org' + u.pathname + '?' + qs + (qs ? '&' : '') + 'api_key=' + env.TMDB_KEY);
    const out = new Response(res.body, { status: res.status, headers: { 'Content-Type': res.headers.get('Content-Type') || 'application/json' } });
    Object.entries(cors).forEach(([k, v]) => out.headers.set(k, v));
    if (res.ok) {
      out.headers.set('Cache-Control', 'public, max-age=600');
      ctx.waitUntil(cache.put(cacheKey, out.clone()));
    }
    return out;
  }
};
