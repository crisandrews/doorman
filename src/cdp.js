// Minimal CDP client: connects to the BROWSER endpoint of the target Chrome (the agent's), injects only the session
// cookies and disconnects. It runs no JS. For sessions in localStorage it opens its own background tab, navigates to
// the origin with a response that CDP itself fabricates (no network, none of the site's JS), writes only the
// registered keys through DOMStorage and closes the tab.
import { isLoopbackHost, DoormanError } from './util.js';

async function withBrowserSocket(cdpUrl, fn, { timeoutMs = 10000 } = {}) {
  const base = new URL(cdpUrl);
  if (base.protocol !== 'http:' || !isLoopbackHost(base.hostname)) throw new DoormanError('target_not_loopback', 500);
  let ver;
  try {
    const res = await fetch(new URL('/json/version', base), { signal: AbortSignal.timeout(timeoutMs) });
    ver = await res.json();
  } catch {
    throw new DoormanError('target_unreachable', 502);
  }
  let wsUrl;
  try {
    wsUrl = new URL(ver.webSocketDebuggerUrl);
  } catch {
    throw new DoormanError('target_bad_version', 502);
  }
  // The advertised endpoint must be the same configured loopback host:port.
  if (!isLoopbackHost(wsUrl.hostname) || wsUrl.port !== base.port || wsUrl.protocol !== 'ws:') {
    throw new DoormanError('target_ws_mismatch', 502);
  }
  const ws = new WebSocket(wsUrl.href);
  const pending = new Map();
  let nextId = 1;
  await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new DoormanError('target_ws_timeout', 502)), timeoutMs);
    ws.onopen = () => {
      clearTimeout(t);
      resolve();
    };
    ws.onerror = () => {
      clearTimeout(t);
      reject(new DoormanError('target_ws_error', 502));
    };
  });
  const listeners = new Set();
  ws.onmessage = (ev) => {
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (msg.method) {
      for (const l of listeners) l(msg);
      return;
    }
    const p = pending.get(msg.id);
    if (!p) return;
    pending.delete(msg.id);
    if (msg.error) p.reject(new DoormanError('target_cdp_error', 502));
    else p.resolve(msg.result);
  };
  const send = (method, params = {}, sessionId = undefined) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const t = setTimeout(() => {
        pending.delete(id);
        reject(new DoormanError('target_cdp_timeout', 502));
      }, timeoutMs);
      pending.set(id, {
        resolve: (v) => {
          clearTimeout(t);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(t);
          reject(e);
        },
      });
      ws.send(JSON.stringify(sessionId ? { id, method, params, sessionId } : { id, method, params }));
    });
  // Waits for a CDP event (optionally from a specific session).
  const waitEvent = (method, sessionId, ms = timeoutMs) =>
    new Promise((resolve, reject) => {
      const l = (msg) => {
        if (msg.method !== method || (sessionId && msg.sessionId !== sessionId)) return;
        clearTimeout(t);
        listeners.delete(l);
        resolve(msg.params || {});
      };
      const t = setTimeout(() => {
        listeners.delete(l);
        reject(new DoormanError('target_cdp_timeout', 502));
      }, ms);
      listeners.add(l);
    });
  try {
    return await fn(send, waitEvent);
  } finally {
    try {
      ws.close();
    } catch {
      // nothing to do
    }
  }
}

function hostOf(domain) {
  return String(domain || '').replace(/^\./, '').toLowerCase();
}

// Converts a Playwright cookie into a CDP CookieParam, keeping httpOnly/secure/sameSite.
export function toCdpCookie(c, site) {
  const siteOrigin = new URL(site.origin);
  const host = hostOf(c.domain) || siteOrigin.hostname;
  // Scheme and port of the allowed origin the cookie belongs to (e.g. an Auth0 cookie on its own domain).
  const origin =
    host === siteOrigin.hostname
      ? siteOrigin
      : (site.allowedOrigins || []).map((o) => new URL(o)).find((u) => u.hostname === host || u.hostname.endsWith('.' + host)) || siteOrigin;
  const secureScheme = origin.protocol === 'https:';
  const port = host === origin.hostname && origin.port ? Number(origin.port) : secureScheme ? 443 : 80;
  const portPart = (secureScheme && port === 443) || (!secureScheme && port === 80) ? '' : `:${port}`;
  const p = {
    name: c.name,
    value: c.value,
    url: `${origin.protocol}//${host}${portPart}${c.path || '/'}`,
    path: c.path || '/',
    secure: Boolean(c.secure),
    httpOnly: Boolean(c.httpOnly),
    sourceScheme: secureScheme ? 'Secure' : 'NonSecure',
    sourcePort: port,
  };
  if (['Strict', 'Lax', 'None'].includes(c.sameSite)) p.sameSite = c.sameSite;
  if (String(c.domain || '').startsWith('.')) p.domain = c.domain;
  if (typeof c.expires === 'number' && c.expires > 0) p.expires = c.expires;
  return p;
}

export async function injectCookies(cdpUrl, cookies, site) {
  const params = cookies.map((c) => toCdpCookie(c, site));
  return withBrowserSocket(cdpUrl, async (send) => {
    await send('Storage.setCookies', { cookies: params });
    const got = await send('Storage.getCookies', {});
    const wanted = new Set(cookies.map((c) => `${c.name}@${hostOf(c.domain)}`));
    const present = new Set();
    for (const k of got.cookies || []) {
      const key = `${k.name}@${hostOf(k.domain)}`;
      if (wanted.has(key)) present.add(k.name);
    }
    return [...present];
  });
}

// Writes only the given items into the target Chrome's localStorage, for an exact origin.
// Returns the names that ended up with the expected value (never the values).
export async function injectLocalStorage(cdpUrl, origin, items) {
  const u = new URL(origin);
  if (u.origin !== origin || !['https:', 'http:'].includes(u.protocol)) throw new DoormanError('storage_bad_origin', 500);
  return withBrowserSocket(cdpUrl, async (send, waitEvent) => {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank', background: true });
    try {
      const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
      await send('Fetch.enable', { patterns: [{ urlPattern: `${origin}/*`, requestStage: 'Request' }] }, sessionId);
      const paused = waitEvent('Fetch.requestPaused', sessionId);
      const nav = send('Page.navigate', { url: `${origin}/__doorman_storage__` }, sessionId);
      const ev = await paused;
      await send(
        'Fetch.fulfillRequest',
        {
          requestId: ev.requestId,
          responseCode: 200,
          responseHeaders: [
            { name: 'Content-Type', value: 'text/html; charset=utf-8' },
            { name: 'Cache-Control', value: 'no-store' },
            { name: 'Content-Security-Policy', value: "default-src 'none'" },
          ],
          body: Buffer.from('<!doctype html><title>doorman</title>').toString('base64'),
        },
        sessionId,
      );
      await nav;
      await send('DOMStorage.enable', {}, sessionId);
      const storageId = { securityOrigin: origin, isLocalStorage: true };
      for (const it of items) await send('DOMStorage.setDOMStorageItem', { storageId, key: it.name, value: it.value }, sessionId);
      const got = await send('DOMStorage.getDOMStorageItems', { storageId }, sessionId);
      const have = new Map((got.entries || []).map(([k, v]) => [k, v]));
      return items.filter((it) => have.get(it.name) === it.value).map((it) => it.name);
    } finally {
      await send('Target.closeTarget', { targetId }).catch(() => {});
    }
  });
}

// For tests/diagnostics only: names (not values) of the cookies present in the target.
export async function listCookieNames(cdpUrl) {
  return withBrowserSocket(cdpUrl, async (send) => {
    const got = await send('Storage.getCookies', {});
    return (got.cookies || []).map((k) => ({ name: k.name, domain: k.domain, httpOnly: k.httpOnly }));
  });
}

export async function clearCookies(cdpUrl) {
  return withBrowserSocket(cdpUrl, async (send) => {
    await send('Storage.clearCookies', {});
    return true;
  });
}
