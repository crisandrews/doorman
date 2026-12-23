// In-memory state of the login requests. None of this is persisted to disk.
// The approval link's token is kept only as a SHA-256 hash.
import { EventEmitter } from 'node:events';
import { randomId, randomToken, sha256 } from './util.js';
import { logger } from './log.js';

export const TERMINAL = new Set(['delivered', 'completed', 'failed', 'blocked', 'expired', 'rejected', 'cancelled']);
export const CHECKPOINT = new Set([...TERMINAL, 'needs_otp']);
const PURGE_AFTER_MS = 10 * 60 * 1000;

export class RequestStore {
  constructor(cfg) {
    this.cfg = cfg;
    this.byId = new Map();
    this.byTokenHash = new Map();
    this.beforeFinish = null; // (req, finalState, extra) => void
    this.timer = setInterval(() => this.sweep(), 500);
    this.timer.unref();
  }

  // auto: a sign-in with the remembered password, without approval. It has no link when created; if the site asks
  // for an SMS code, one is issued (issueLink) so the owner can type it.
  // proposal: a new site the agent proposed ({ def, hash, changed, previousOrigin }); see src/newsites.js.
  create({ site, mode, action, ttlSeconds, reason, auto = false, proposal = null }) {
    const token = auto ? null : randomToken(32);
    const now = Date.now();
    const req = {
      id: randomId(),
      site,
      mode,
      action: action || null,
      reason: reason || null, // why the agent is asking (its own text; shown escaped)
      auto,
      proposal,
      tokenHash: token ? sha256(token) : null,
      linkToken: null, // auto: the code link, only while waiting for it (the API gives it to the agent)
      createdAt: now,
      expiresAt: now + (ttlSeconds || this.cfg.approval.ttlSeconds) * 1000,
      otpDeadline: null,
      state: 'pending',
      renders: new Map(), // sha256(bind) -> csrf (each view of the form)
      renderCount: 0, // views of the form, including the ones repeated after an invalid username
      ownerBindHash: null, // browser that submitted the credentials
      otpCsrf: null,
      otp: null, // { resolve, reject } while waiting for the code
      csrfFailures: 0,
      error: null,
      result: null,
      abort: new AbortController(),
      events: new EventEmitter(),
      finishedAt: null,
      seen: new Set(['pending']), // states it went through (for the approval page's steps)
      // Screenshots for the approval page: { jpeg } or { omitted: reason }. In memory only: they never go to disk, to
      // the API (publicView) or to the logs, and they are dropped together with the request. `preview` is the login
      // page's preview (before approving, nothing typed); `login` and `failure` come from the browser that signs in.
      shots: {},
      previewPending: false,
      previewAbort: null,
      // "Remember on this Mac": the username and password already encrypted at approval time (stored only if the
      // sign-in ends well) and the hash of the approving phone's cookie (it opens the history page).
      rememberBlob: null,
      deviceHash: null,
      autoSkipped: null, // a password was remembered but approval is requested this time: 'daily_limit' or 'last_auto_failed'
    };
    req.events.setMaxListeners(50);
    this.byId.set(req.id, req);
    if (req.tokenHash) this.byTokenHash.set(req.tokenHash, req);
    return { req, token };
  }

  // A new link for a request (the SMS code link of an automatic sign-in). It replaces the previous one.
  issueLink(req) {
    const token = randomToken(32);
    if (req.tokenHash) this.byTokenHash.delete(req.tokenHash);
    req.tokenHash = sha256(token);
    this.byTokenHash.set(req.tokenHash, req);
    req.linkToken = token;
    return token;
  }

  findByToken(token) {
    if (typeof token !== 'string' || token.length < 20 || token.length > 100) return null;
    return this.byTokenHash.get(sha256(token)) || null;
  }

  get(id) {
    return this.byId.get(id) || null;
  }

  active() {
    return [...this.byId.values()].filter((r) => !TERMINAL.has(r.state));
  }

  setState(req, state, extra = {}) {
    if (TERMINAL.has(req.state)) return false;
    // Before closing: the remembered-password vault saves or forgets, and may add data to the result or the error.
    if (TERMINAL.has(state) && this.beforeFinish) {
      try {
        this.beforeFinish(req, state, extra);
      } catch (err) {
        logger.error('finish_hook_error', { request_id: req.id, err: { name: err?.name } });
      }
    }
    req.state = state;
    req.seen.add(state);
    if (extra.error) req.error = extra.error;
    if (extra.result) req.result = extra.result;
    if (TERMINAL.has(state)) {
      req.finishedAt = Date.now();
      req.renders.clear();
      req.linkToken = null;
      req.rememberBlob = null;
      req.previewAbort?.abort();
      if (req.otp) {
        req.otp.reject(new Error('request_closed'));
        req.otp = null;
      }
      req.abort.abort();
    }
    logger.info('state', { request_id: req.id, site: req.site.id, state, error: req.error?.code || undefined });
    req.events.emit('state', state);
    return true;
  }

  // Waits for a checkpoint (a final state or a code request) for up to ms. With anyChange it also returns on any
  // state change or new screenshot (the 'shot' event): that is how the progress page updates.
  waitCheckpoint(req, ms, { anyChange = false } = {}) {
    if (CHECKPOINT.has(req.state)) return Promise.resolve(req.state);
    return new Promise((resolve) => {
      const finish = () => {
        clearTimeout(t);
        req.events.off('state', onState);
        req.events.off('shot', onShot);
        req.events.off('progress', onShot);
        resolve(req.state);
      };
      const onState = (s) => {
        if (anyChange || CHECKPOINT.has(s)) finish();
      };
      const onShot = () => {
        if (anyChange) finish();
      };
      const t = setTimeout(finish, ms);
      req.events.on('state', onState);
      req.events.on('shot', onShot);
      req.events.on('progress', onShot);
    });
  }

  // Progress within a single state (e.g. 'handoff': the check passed and it is delivering). It doesn't change the
  // state or the API: it only marks the step for the approval page and wakes it up.
  mark(req, stage) {
    req.seen.add(stage);
    req.events.emit('progress', stage);
  }

  sweep() {
    const now = Date.now();
    for (const req of this.byId.values()) {
      if (req.state === 'pending' && now > req.expiresAt) {
        this.setState(req, 'expired', { error: { code: 'approval_expired' } });
      } else if (req.state === 'needs_otp' && req.otpDeadline && now > req.otpDeadline) {
        this.setState(req, 'expired', { error: { code: 'otp_timeout' } });
      } else if (TERMINAL.has(req.state) && req.finishedAt && now - req.finishedAt > PURGE_AFTER_MS) {
        this.byId.delete(req.id);
        if (req.tokenHash) this.byTokenHash.delete(req.tokenHash);
      }
    }
  }

  close() {
    clearInterval(this.timer);
    for (const req of this.active()) this.setState(req, 'cancelled', { error: { code: 'shutdown' } });
  }
}

export function publicView(req) {
  return {
    request_id: req.id,
    state: req.state,
    site: { id: req.site.id, name: req.site.name, origin: req.site.origin },
    mode: req.mode,
    action: req.action,
    reason: req.reason,
    // true: the doorman signs in with the remembered password, without asking for approval. The agent must tell the owner.
    auto: req.auto,
    // true: a site that isn't in the list yet; the owner approves its address and, if it signs in, it is added.
    new_site: Boolean(req.proposal),
    created_at: new Date(req.createdAt).toISOString(),
    expires_at: new Date(req.expiresAt).toISOString(),
    result: req.result || null,
    error: req.error || null,
  };
}
