// Local API for the agent, authenticated with a Bearer token.
// The agent can only: list the registered sites, ask for login_request(site[, reason]), check the status, cancel and
// forget a remembered password. With newSites.enabled it can also propose a site that isn't registered (new_site: a
// definition the owner approves on the phone; see src/newsites.js) and forget one that was added that way. It never
// sees credentials: neither the ones the owner types nor the remembered ones.
import { readBody, safeEqual, sendJson, DoormanError } from './util.js';
import { logger } from './log.js';
import { publicView, TERMINAL } from './store.js';

const SITE_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
const REASON_MAX = 140;
// A site definition (new_site) is larger than the rest of the request.
const BODY_MAX = 16384;

export function createApiHandler({ cfg, store, agentToken, approvalBase, apiBase, vault = null, startLogin = null, startPreview = null, newSites = null }) {
  const rememberOn = (site) => Boolean(vault && cfg.remember?.enabled && site.remember);
  // Registered sites first; then the ones the owner added from the phone.
  const findSite = (id) => cfg.sites.get(id) || newSites?.learned.get(id) || null;

  // What the agent sees of a request. An automatic sign-in waiting for the SMS code carries otp_url: the link the agent
  // sends to the owner so they can type it (useless without the code, which arrives on the owner's phone).
  function view(req) {
    const v = publicView(req);
    if (req.auto && req.state === 'needs_otp' && req.linkToken) v.otp_url = `${approvalBase()}/a/${req.linkToken}/code`;
    return v;
  }

  function allowedHost(host) {
    const base = new URL(apiBase());
    const port = base.port;
    return new Set([`127.0.0.1:${port}`, `localhost:${port}`]).has(String(host || '').toLowerCase());
  }

  function authorized(httpReq) {
    const auth = String(httpReq.headers.authorization || '');
    if (!auth.startsWith('Bearer ')) return false;
    return safeEqual(auth.slice(7), agentToken);
  }

  async function readJson(httpReq) {
    const ct = String(httpReq.headers['content-type'] || '');
    if (!ct.toLowerCase().startsWith('application/json')) throw new DoormanError('bad_content_type', 415);
    const buf = await readBody(httpReq, BODY_MAX);
    try {
      return JSON.parse(buf.toString('utf8') || '{}');
    } catch {
      throw new DoormanError('bad_json', 400);
    }
  }

  async function loginRequest(httpReq, res) {
    const body = await readJson(httpReq);
    if (!body || typeof body !== 'object' || Array.isArray(body)) return sendJson(res, 400, { error: 'bad_json' });
    let site;
    let proposal = null;
    if (body.new_site !== undefined) {
      // A site that isn't registered: only with newSites.enabled, and the owner approves its address on the phone.
      if (!newSites) {
        logger.warn('login_request_rejected', { reason: 'new_sites_disabled' });
        return sendJson(res, 403, { error: 'new_sites_disabled' });
      }
      if (body.site !== undefined && (typeof body.site !== 'string' || !SITE_ID.test(body.site))) {
        return sendJson(res, 400, { error: 'bad_new_site', detail: '"site" must be the new site\'s id' });
      }
      const prepared = newSites.prepare(body.new_site, body.site);
      site = prepared.site;
      proposal = prepared.proposal;
    } else {
      const siteId = body.site;
      site = typeof siteId === 'string' && SITE_ID.test(siteId) ? findSite(siteId) : null;
      if (!site) {
        // Covers URLs, lookalike domains and any site the owner didn't register.
        logger.warn('login_request_rejected', { reason: 'site_not_registered' });
        return sendJson(res, 404, { error: 'site_not_registered' });
      }
    }
    const mode = body.mode === 'action' ? 'action' : body.mode === undefined || body.mode === 'cookies' ? 'cookies' : null;
    if (!mode) return sendJson(res, 400, { error: 'bad_mode' });
    let action = null;
    if (mode === 'action') {
      action = body.action;
      if (typeof action !== 'string' || !Object.hasOwn(site.actions, action)) return sendJson(res, 400, { error: 'action_not_registered' });
    }
    // Why it is asking (optional): one short line shown, escaped, on the approval page. No line breaks and no control
    // or format characters (such as the ones that reverse text).
    let reason = null;
    if (body.reason !== undefined && body.reason !== null) {
      if (typeof body.reason !== 'string') return sendJson(res, 400, { error: 'bad_reason' });
      reason = body.reason.trim();
      if (!reason || [...reason].length > REASON_MAX || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(reason)) return sendJson(res, 400, { error: 'bad_reason' });
    }
    // The agent can SHORTEN the expiry (never extend it beyond the configuration).
    let ttlSeconds = cfg.approval.ttlSeconds;
    if (body.ttl_seconds !== undefined) {
      if (!Number.isInteger(body.ttl_seconds) || body.ttl_seconds < 1) return sendJson(res, 400, { error: 'bad_ttl' });
      ttlSeconds = Math.min(ttlSeconds, body.ttl_seconds);
    }
    // A site added from the phone (or proposed now): its hosts must resolve only to public addresses. Checked here,
    // again before the doorman's Chrome starts and right before typing (src/newsites.js).
    if (proposal && newSites.leftToday() <= 0) return sendJson(res, 429, { error: 'new_site_daily_limit', per_day: newSites.maxPerDay });
    if (proposal || site.source === 'learned') await newSites.guard.resolve(site);
    // After the DNS check (it waits): the limits are checked right before the request is created.
    if (proposal && newSites.leftToday() <= 0) return sendJson(res, 429, { error: 'new_site_daily_limit', per_day: newSites.maxPerDay });
    const active = store.active();
    if (active.length >= cfg.limits.maxActiveRequests) return sendJson(res, 429, { error: 'too_many_active_requests' });
    if (active.some((r) => r.site.id === site.id)) return sendJson(res, 409, { error: 'request_in_progress' });
    // Remembered password: signs in without approval (auto: true, no link) unless the daily limit was reached or the
    // last automatic sign-in didn't end well; then approval is requested and auto_skipped says why. Never for a new
    // site: "Remember" only exists once the owner approved it and it was added.
    let autoSkipped = null;
    if (!proposal && rememberOn(site) && vault.has(site.id)) {
      const check = vault.autoCheck(site.id);
      const creds = check.ok ? vault.open(site.id) : null;
      if (creds) {
        const { req } = store.create({ site, mode, action, ttlSeconds, reason, auto: true });
        vault.noteAutoStart(site.id);
        logger.info('login_request', { request_id: req.id, site: site.id, mode, action, with_reason: Boolean(reason), auto: true });
        startLogin(req, creds);
        return sendJson(res, 201, view(req));
      }
      autoSkipped = check.ok ? 'unreadable' : check.reason;
    }
    const { req, token } = store.create({ site, mode, action, ttlSeconds, reason, proposal });
    req.autoSkipped = autoSkipped;
    if (proposal) {
      // Who proposed what: it counts towards the daily cap and goes to the history and the log (addresses only).
      newSites.learned.noteProposal(site, { requestId: req.id.slice(-6), changed: proposal.changed });
      logger.info('new_site_proposed', {
        request_id: req.id,
        site: site.id,
        origin: site.origin,
        other_origins: site.allowedOrigins.filter((o) => o !== site.origin),
        changed: proposal.changed,
      });
    }
    // Only whether a reason came is logged: its text is written by the agent and doesn't go to the logs.
    logger.info('login_request', { request_id: req.id, site: site.id, mode, action, with_reason: Boolean(reason), ...(autoSkipped ? { auto_skipped: autoSkipped } : {}) });
    // The site preview for the approval page starts now: it is usually ready by the time the owner opens the link.
    startPreview?.(req);
    // The link goes to the owner's phone. The agent forwards it, but it is useless to the agent without the owner's credentials.
    return sendJson(res, 201, { ...view(req), auto_skipped: autoSkipped, approval_url: `${approvalBase()}/a/${token}` });
  }

  return async function handle(httpReq, res) {
    try {
      if (!allowedHost(httpReq.headers.host)) return sendJson(res, 421, { error: 'bad_host' });
      if (!authorized(httpReq)) {
        logger.warn('api_denied', { reason: 'unauthorized' });
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      const url = new URL(httpReq.url, 'http://x');
      const method = httpReq.method;
      if (method === 'GET' && url.pathname === '/v1/health') return sendJson(res, 200, { ok: true });
      if (method === 'GET' && url.pathname === '/v1/sites') {
        const info = (s, learned) => ({
          id: s.id,
          name: s.name,
          origin: s.origin,
          actions: Object.keys(s.actions),
          remembered: rememberOn(s) && vault.has(s.id),
          // true: added by the owner from the phone (not in the configuration).
          learned,
        });
        return sendJson(res, 200, {
          sites: [...[...cfg.sites.values()].map((s) => info(s, false)), ...(newSites ? newSites.learned.all().map((s) => info(s, true)) : [])],
          // Page where the owner sees the automatic sign-ins and forgets passwords (it only opens on their phone).
          history_url: vault && cfg.remember?.enabled ? `${approvalBase()}/history` : null,
          // Whether the agent may propose a site that isn't in the list, and how many more it can propose today.
          new_sites: newSites ? { enabled: true, per_day: newSites.maxPerDay, left_today: newSites.leftToday() } : { enabled: false },
        });
      }
      // Forget a remembered password (e.g. when the owner asks for it in the chat). Never save or read one.
      let f = /^\/v1\/sites\/([a-z0-9][a-z0-9-]{0,39})\/forget$/.exec(url.pathname);
      if (f && method === 'POST') {
        if (!findSite(f[1])) return sendJson(res, 404, { error: 'site_not_registered' });
        const forgotten = Boolean(vault && vault.forget(f[1], 'agent'));
        logger.info('remember_forget_agent', { site: f[1], forgotten });
        return sendJson(res, 200, { site: f[1], forgotten });
      }
      // Forget a site added from the phone (e.g. when the owner asks for it in the chat), with its remembered password.
      // The registered ones are only removed from the configuration, by the owner.
      f = /^\/v1\/sites\/([a-z0-9][a-z0-9-]{0,39})\/forget_site$/.exec(url.pathname);
      if (f && method === 'POST') {
        if (cfg.sites.has(f[1])) return sendJson(res, 409, { error: 'site_registered' });
        if (!newSites || !newSites.learned.has(f[1])) return sendJson(res, 404, { error: 'site_not_registered' });
        if (store.active().some((r) => r.site.id === f[1])) return sendJson(res, 409, { error: 'request_in_progress' });
        newSites.learned.forget(f[1], 'agent');
        const passwordForgotten = Boolean(vault && vault.forget(f[1], 'site_forgotten'));
        logger.info('learned_site_forgotten', { site: f[1], by: 'agent', password_forgotten: passwordForgotten });
        return sendJson(res, 200, { site: f[1], forgotten: true, password_forgotten: passwordForgotten });
      }
      if (method === 'POST' && url.pathname === '/v1/login_request') return await loginRequest(httpReq, res);
      let m = /^\/v1\/requests\/(req_[A-Za-z0-9_-]{6,40})$/.exec(url.pathname);
      if (m && method === 'GET') {
        const req = store.get(m[1]);
        if (!req) return sendJson(res, 404, { error: 'not_found' });
        return sendJson(res, 200, view(req));
      }
      m = /^\/v1\/requests\/(req_[A-Za-z0-9_-]{6,40})\/cancel$/.exec(url.pathname);
      if (m && method === 'POST') {
        const req = store.get(m[1]);
        if (!req) return sendJson(res, 404, { error: 'not_found' });
        if (!TERMINAL.has(req.state)) store.setState(req, 'cancelled', { error: { code: 'cancelled_by_agent' } });
        return sendJson(res, 200, view(req));
      }
      return sendJson(res, 404, { error: 'not_found' });
    } catch (err) {
      if (err instanceof DoormanError) {
        // A refused new site or address: the reason code (and the host) goes to the log and back to the agent.
        if (err.extra) logger.warn('login_request_rejected', { reason: err.code, detail: err.extra.reason || null, host: err.extra.host || null });
        return sendJson(res, err.httpStatus, { error: err.code, ...(err.extra || {}) });
      }
      logger.error('api_error', { err: { name: err?.name } });
      return sendJson(res, 500, { error: 'internal_error' });
    }
  };
}
