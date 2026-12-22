// "Remember on this Mac": remembered passwords for signing in without asking for approval. It is opt-in at three
// levels: the configuration (remember.enabled), the site (remember: false opts it out) and the owner, who ticks the
// box when approving. Credentials are only stored if that sign-in ended well.
//
// Where and how:
// - dataDir/remembered/vault.json: per site, the username and password encrypted with AES-256-GCM (random IV, the
//   site id as associated data: a blob is useless for another site), plus metadata without secrets (dates, the
//   day's uses) and the usage history.
// - dataDir/remembered/key: the key (32 random bytes), separate from the encrypted file.
// - Directory 700 and files 600 owned by the service user: the agent, which runs as another user, cannot read them.
//   Anyone with the service's or root's privileges could (the key is on the same disk); see the README,
//   "Remembered logins".
//
// Rules: a cap on automatic sign-ins per site in 24 hours; if the site rejects a remembered password, or the site
// exposes the password or the username, it is forgotten; if an automatic sign-in fails for another reason, the next
// one asks for approval again (until a sign-in ends well).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { logger } from './log.js';
import { safeEqual } from './util.js';

const VERSION = 1;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_HISTORY = 200;
const MAX_DEVICES = 5;
const KEY_BYTES = 32;

export class Vault {
  constructor({ dir, maxAutoPerDay = 10, now = () => Date.now() }) {
    this.dir = dir;
    this.file = path.join(dir, 'vault.json');
    this.keyFile = path.join(dir, 'key');
    this.maxAutoPerDay = maxAutoPerDay;
    this.now = now;
    this.key = null;
    this.data = emptyData();
    this.load();
  }

  load() {
    let raw;
    try {
      raw = fs.readFileSync(this.file, 'utf8');
    } catch (e) {
      if (e.code !== 'ENOENT') logger.warn('vault_unreadable', { code: e.code || null });
      return;
    }
    try {
      const d = JSON.parse(raw);
      if (!d || d.version !== VERSION || !d.sites || typeof d.sites !== 'object' || Array.isArray(d.sites)) throw new Error('format');
      this.data = {
        version: VERSION,
        sites: d.sites,
        history: Array.isArray(d.history) ? d.history : [],
        devices: Array.isArray(d.devices) ? d.devices : [],
      };
    } catch {
      // A damaged file is of no use: start from scratch (the next save replaces it).
      logger.warn('vault_invalid', {});
    }
  }

  ensureDir() {
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(this.dir, 0o700);
  }

  save() {
    this.ensureDir();
    const tmp = `${this.file}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  // The key is created when the first password is stored. If it exists but is unusable, it isn't overwritten:
  // without a key nothing is remembered.
  loadKey(create) {
    if (this.key) return this.key;
    try {
      const k = Buffer.from(fs.readFileSync(this.keyFile, 'utf8').trim(), 'base64');
      if (k.length !== KEY_BYTES) {
        logger.warn('vault_key_invalid', {});
        return null;
      }
      this.key = k;
    } catch (e) {
      if (e.code !== 'ENOENT') {
        logger.warn('vault_key_unreadable', { code: e.code || null });
        return null;
      }
      if (!create) return null;
      this.ensureDir();
      const k = crypto.randomBytes(KEY_BYTES);
      fs.writeFileSync(this.keyFile, k.toString('base64') + '\n', { mode: 0o600, flag: 'wx' });
      this.key = k;
    }
    return this.key;
  }

  aad(siteId) {
    return Buffer.from(`doorman:remembered:v${VERSION}:${siteId}`, 'utf8');
  }

  // Encrypts right away (at approval time): what stays on the request until the sign-in ends is the blob, not the password.
  seal(siteId, { username, password }) {
    const key = this.loadKey(true);
    if (!key) return null;
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    c.setAAD(this.aad(siteId));
    const pt = Buffer.from(JSON.stringify({ u: username, p: password }), 'utf8');
    const ct = Buffer.concat([c.update(pt), c.final()]);
    pt.fill(0);
    return { iv: iv.toString('base64'), ct: ct.toString('base64'), tag: c.getAuthTag().toString('base64') };
  }

  unseal(siteId, blob) {
    const key = this.loadKey(false);
    if (!key || !blob || typeof blob !== 'object') return null;
    let pt = null;
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(String(blob.iv), 'base64'));
      d.setAAD(this.aad(siteId));
      d.setAuthTag(Buffer.from(String(blob.tag), 'base64'));
      pt = Buffer.concat([d.update(Buffer.from(String(blob.ct), 'base64')), d.final()]);
      const j = JSON.parse(pt.toString('utf8'));
      if (typeof j.u !== 'string' || typeof j.p !== 'string' || !j.u || !j.p) return null;
      return { username: j.u, password: j.p };
    } catch {
      return null;
    } finally {
      pt?.fill(0);
    }
  }

  has(siteId) {
    return Object.hasOwn(this.data.sites, siteId) && Boolean(this.data.sites[siteId]?.blob);
  }

  // Stores (or replaces) a site's password after a sign-in that ended well.
  commit(siteId, blob, { deviceHash = null, requestId = null } = {}) {
    if (!blob) return false;
    this.data.sites[siteId] = { blob, savedAt: this.now(), lastUsedAt: this.now(), autoUses: [], lastAutoFailed: false };
    if (deviceHash) this.addDevice(deviceHash);
    this.log(siteId, 'saved', { req: requestId });
    this.save();
    logger.info('remember_saved', { site: siteId });
    return true;
  }

  // Decrypts for an automatic sign-in. If that isn't possible (lost key, tampered file), the password is forgotten.
  open(siteId) {
    if (!this.has(siteId)) return null;
    const creds = this.unseal(siteId, this.data.sites[siteId].blob);
    if (!creds) this.forget(siteId, 'unreadable');
    return creds;
  }

  // Can it sign in on its own right now? { ok } or { ok: false, reason }.
  autoCheck(siteId) {
    const e = this.has(siteId) ? this.data.sites[siteId] : null;
    if (!e) return { ok: false, reason: null };
    if (e.lastAutoFailed) return { ok: false, reason: 'last_auto_failed' };
    if (this.usesLast24h(e) >= this.maxAutoPerDay) return { ok: false, reason: 'daily_limit' };
    return { ok: true };
  }

  usesLast24h(e) {
    const now = this.now();
    return (e?.autoUses || []).filter((t) => now - t < DAY_MS).length;
  }

  // Each automatic attempt counts towards the cap from the moment it starts (even if it fails later).
  noteAutoStart(siteId) {
    const e = this.has(siteId) ? this.data.sites[siteId] : null;
    if (!e) return;
    const now = this.now();
    e.autoUses = [...(e.autoUses || []).filter((t) => now - t < DAY_MS), now];
    this.save();
  }

  noteResult(siteId, { auto, ok, state, code = null, requestId = null }) {
    const e = this.has(siteId) ? this.data.sites[siteId] : null;
    if (e) {
      if (ok) {
        e.lastUsedAt = this.now();
        e.lastAutoFailed = false;
      } else if (auto) {
        e.lastAutoFailed = true;
      }
    }
    if (auto) this.log(siteId, ok ? 'auto' : 'auto_failed', { state, code, req: requestId });
    if (e || auto) this.save();
  }

  forget(siteId, by) {
    if (!Object.hasOwn(this.data.sites, siteId)) return false;
    delete this.data.sites[siteId];
    this.log(siteId, 'forgotten', { by });
    this.save();
    logger.info('remember_forgotten', { site: siteId, by });
    return true;
  }

  forgetAll(by) {
    const ids = Object.keys(this.data.sites);
    for (const id of ids) {
      delete this.data.sites[id];
      this.log(id, 'forgotten', { by });
    }
    if (ids.length) {
      this.save();
      logger.info('remember_forgotten', { sites: ids, by });
    }
    return ids;
  }

  log(siteId, type, extra = {}) {
    const entry = { at: this.now(), site: siteId, type };
    for (const [k, v] of Object.entries(extra)) if (v !== null && v !== undefined) entry[k] = v;
    this.data.history.push(entry);
    if (this.data.history.length > MAX_HISTORY) this.data.history.splice(0, this.data.history.length - MAX_HISTORY);
  }

  // Phones that can open the history page: the ones that approved with "Remember" ticked (only their cookie's hash).
  addDevice(hash) {
    this.data.devices = [{ hash, at: this.now() }, ...this.data.devices.filter((d) => d.hash !== hash)].slice(0, MAX_DEVICES);
  }

  // A phone that approved a new site (src/newsites.js) can also open the history, where the added sites are listed.
  trustDevice(hash) {
    if (typeof hash !== 'string' || hash.length !== 64) return;
    this.addDevice(hash);
    this.save();
  }

  deviceValid(hash) {
    return typeof hash === 'string' && hash.length === 64 && this.data.devices.some((d) => safeEqual(String(d.hash), hash));
  }

  list() {
    return Object.entries(this.data.sites)
      .filter(([, e]) => e?.blob)
      .map(([site, e]) => ({
        site,
        savedAt: e.savedAt,
        lastUsedAt: e.lastUsedAt || null,
        autoLast24h: this.usesLast24h(e),
        lastAutoFailed: Boolean(e.lastAutoFailed),
      }));
  }

  history(limit = 50) {
    return this.data.history.slice(-limit).reverse();
  }
}

function emptyData() {
  return { version: VERSION, sites: {}, history: [], devices: [] };
}

// When a request closes (store.beforeFinish), before its final state is published:
// - With approval and "Remember" ticked: if it ended well, the password is stored and the result says so
//   (result.remembered). A sign-in with approval that ends well also re-enables automatic sign-ins.
// - Automatic: the result is recorded. If the site rejected the password or exposed the details, it is forgotten. If
//   it didn't end well, error.fallback = 'approval': the agent asks again and this time gets the approval link. If the
//   owner cancelled it from the code link, the next one asks for approval, but no new link is sent now.
const NEUTRAL = new Set(['cancelled_by_agent', 'shutdown']);
const OWNER_SAID_NO = new Set(['rejected_by_owner', 'too_many_failures']);
const FORGET_ON = { login_rejected: 'rejected', leak_detected: 'leak' };

export function finishRemember(vault, req, state, extra) {
  const site = req.site.id;
  const ok = state === 'delivered' || state === 'completed';
  const requestId = req.id.slice(-6);
  if (!req.auto) {
    if (ok && req.rememberBlob) {
      if (vault.commit(site, req.rememberBlob, { deviceHash: req.deviceHash, requestId })) extra.result = { ...(extra.result || {}), remembered: true };
    } else if (ok && vault.has(site)) {
      vault.noteResult(site, { auto: false, ok: true, state, requestId });
    }
    return;
  }
  const code = extra.error?.code || null;
  if (ok) return vault.noteResult(site, { auto: true, ok: true, state, requestId });
  if (NEUTRAL.has(code)) return;
  vault.noteResult(site, { auto: true, ok: false, state, code, requestId });
  if (OWNER_SAID_NO.has(code)) return;
  if (FORGET_ON[code]) {
    vault.forget(site, FORGET_ON[code]);
    extra.error = { ...(extra.error || {}), forgotten: true, fallback: 'approval' };
    return;
  }
  extra.error = { ...(extra.error || { code: state }), fallback: 'approval' };
}
