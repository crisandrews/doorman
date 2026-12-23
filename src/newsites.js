// Sites the owner adds from the phone ("new sites"; off unless newSites.enabled). The agent proposes a site definition
// (the same shape as a `sites[]` entry of the configuration). The approval page shows the owner that the site is new,
// its exact address and every other address it will contact, next to the preview of its login page, and asks for an
// explicit confirmation. If that sign-in ends well, the doorman saves the site in its data directory
// (dataDir/sites/learned.json, owned by the service user: never the configuration) and later requests use its id.
//
// Guards, on top of everything a registered site gets:
// - https on the default port and a DNS name: no IP literals, localhost, single-label names or special-use and
//   private domains (.local, .internal, .ts.net…), and never the doorman's own host;
// - every host must resolve only to public addresses. Checked when the request arrives, before the doorman's Chrome
//   starts and right before typing. That Chrome is pinned to the checked addresses (--host-resolver-rules) and can't
//   resolve any other host, which also stops the redirect hops the network filter can't intercept;
// - plain CSS selectors, at most 8 other origins and a one-line name;
// - a cap of new-site requests per 24 hours, and a history of who proposed what and how it ended;
// - "Remember on this Mac" only once the site is learned. Learning a site forgets any password remembered under its
//   id, and a learned site whose definition changes needs approval again. Registered sites keep priority: a proposal
//   can't reuse their id or their origin.
import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { validateSite } from './config.js';
import { DoormanError } from './util.js';
import { logger } from './log.js';

const VERSION = 1;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_HISTORY = 200;
export const MAX_LEARNED = 50;
export const MAX_OTHER_ORIGINS = 8;
const NAME_MAX = 60;
const LOOKUP_TIMEOUT_MS = 5000;

// The keys a proposal may have: those of a site in the configuration. Keys starting with "_" are comments and dropped.
const SITE_KEYS = new Set([
  'id',
  'name',
  'origin',
  'allowedOrigins',
  'loginPath',
  'landingPath',
  'selectors',
  'sessionCookies',
  'sessionLocalStorage',
  'successPath',
  'usernameKind',
  'rutFormat',
  'inputMode',
  'allowUsernameInPage',
  'remember',
  'actions',
]);
const SELECTOR_KEYS = ['username', 'password', 'submit', 'success', 'error', 'otp', 'otpSubmit'];
// When a proposal leaves out a field selector: the standard autocomplete attributes. An explicit selector comes first.
export const DEFAULT_SELECTORS = Object.freeze({
  username: 'input[autocomplete~="username"]',
  password: 'input[autocomplete~="current-password"]',
  otp: 'input[autocomplete~="one-time-code"]',
});
const CONTROL = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
// Playwright selector engines (xpath=, text=, internal:…) and ">>" chains, which can reach into frames: not in proposals.
const ENGINE_PREFIX = /^\s*[A-Za-z0-9_+:*-]+\s*=/;

// Special-use and private names (RFC 6761, 6762, 7686, 8375, 9476 and common private suffixes), the tailnet's
// MagicDNS names and localhost.
const LOCAL_SUFFIXES = [
  'localhost',
  'local',
  'localdomain',
  'internal',
  'intranet',
  'lan',
  'home',
  'corp',
  'private',
  'arpa',
  'test',
  'example',
  'invalid',
  'onion',
  'alt',
  'ts.net',
  'tailscale.net',
];

export function needsAddressGuard(site) {
  return site?.source === 'learned' || site?.source === 'proposed';
}

function badNewSite(detail) {
  return new DoormanError('bad_new_site', 400, { detail: String(detail).slice(0, 200) });
}

function refused(reason, host, kind = null) {
  return new DoormanError('site_address_refused', 403, { reason, host: String(host).slice(0, 255), ...(kind ? { address_kind: kind } : {}) });
}

// JSON with the object keys in order: the same definition always gives the same text (and hash).
export function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v)
      .sort()
      .filter((k) => v[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(v ?? null);
}

// Hash of a validated site: a learned site whose definition changes gets another hash and needs approval again.
export function siteHash(site) {
  const plain = { ...site };
  for (const k of ['source', 'hash', 'learnedAt']) delete plain[k];
  return crypto.createHash('sha256').update(canonicalJson(plain)).digest('hex');
}

function plainCss(sel) {
  if (typeof sel !== 'string') return true; // the config validator reports the type
  return !sel.includes('>>') && !ENGINE_PREFIX.test(sel) && !/internal:/i.test(sel) && !CONTROL.test(sel);
}

const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

// The proposal as it will be validated, hashed and saved: no comments or unknown keys, the default field selectors
// where they were left out, plain CSS only and a one-line name. Throws bad_new_site.
export function proposalDefinition(raw) {
  if (!isPlainObject(raw)) throw badNewSite('new_site must be an object');
  const def = {};
  for (const [k, v] of Object.entries(raw)) {
    if (k.startsWith('_')) continue;
    if (!SITE_KEYS.has(k)) throw badNewSite(`unknown key "${k.slice(0, 40)}"`);
    def[k] = v;
  }
  let copy;
  try {
    copy = JSON.parse(JSON.stringify(def));
  } catch {
    throw badNewSite('new_site must be plain JSON');
  }
  if (copy.name !== undefined) {
    const name = copy.name;
    if (typeof name !== 'string' || !name.trim() || [...name].length > NAME_MAX || CONTROL.test(name)) {
      throw badNewSite(`name: one line of up to ${NAME_MAX} characters`);
    }
    copy.name = name.trim();
  }
  if (copy.selectors !== undefined && !isPlainObject(copy.selectors)) throw badNewSite('selectors must be an object');
  const sel = {};
  for (const k of SELECTOR_KEYS) if (copy.selectors?.[k] != null) sel[k] = copy.selectors[k];
  if (sel.username == null) sel.username = DEFAULT_SELECTORS.username;
  if (sel.password == null) sel.password = DEFAULT_SELECTORS.password;
  if (sel.otp == null && sel.otpSubmit != null) sel.otp = DEFAULT_SELECTORS.otp;
  copy.selectors = sel;
  for (const k of SELECTOR_KEYS) if (!plainCss(sel[k])) throw badNewSite(`selectors.${k}: plain CSS only (no ">>", engines such as xpath= or text=, or line breaks)`);
  if (isPlainObject(copy.actions)) {
    for (const [name, a] of Object.entries(copy.actions)) {
      if (!isPlainObject(a?.extract)) continue;
      for (const [k, s] of Object.entries(a.extract)) if (!plainCss(s)) throw badNewSite(`actions.${name.slice(0, 40)}.extract.${k.slice(0, 40)}: plain CSS only`);
    }
  }
  if (Array.isArray(copy.allowedOrigins) && copy.allowedOrigins.length > MAX_OTHER_ORIGINS) throw badNewSite(`allowedOrigins: at most ${MAX_OTHER_ORIGINS}`);
  return JSON.parse(canonicalJson(copy));
}

// ---- Addresses ------------------------------------------------------------------------------

function v4bytes(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s));
  if (!m) return null;
  const b = m.slice(1).map(Number);
  return b.every((x) => x <= 255) ? b : null;
}

function v6bytes(input) {
  let s = String(input).replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!net.isIPv6(s)) return null;
  let v4 = null;
  const lastColon = s.lastIndexOf(':');
  if (s.slice(lastColon + 1).includes('.')) {
    v4 = v4bytes(s.slice(lastColon + 1));
    if (!v4) return null;
    s = s.slice(0, lastColon + 1);
    if (!s.endsWith('::')) s = s.slice(0, -1);
  }
  const needed = v4 ? 6 : 8;
  let groups;
  if (s.includes('::')) {
    const [l, r] = s.split('::');
    const left = l ? l.split(':') : [];
    const right = r ? r.split(':') : [];
    const fill = needed - left.length - right.length;
    if (fill < 0) return null;
    groups = [...left, ...Array(fill).fill('0'), ...right];
  } else {
    groups = s ? s.split(':') : [];
  }
  if (groups.length !== needed || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  const bytes = groups.flatMap((g) => {
    const n = parseInt(g, 16);
    return [n >> 8, n & 255];
  });
  return v4 ? [...bytes, ...v4] : bytes;
}

function inPrefix(bytes, net, prefix) {
  for (let i = 0; i < prefix; i++) {
    const shift = 7 - (i % 8);
    if (((bytes[i >> 3] >> shift) & 1) !== ((net[i >> 3] >> shift) & 1)) return false;
  }
  return true;
}

const V4_BLOCKS = [
  ['0.0.0.0', 8, 'unspecified'],
  ['10.0.0.0', 8, 'private'],
  ['100.64.0.0', 10, 'shared'], // carrier-grade NAT; Tailscale addresses live here
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link_local'],
  ['172.16.0.0', 12, 'private'],
  ['192.0.0.0', 24, 'reserved'],
  ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, 'reserved'],
  ['192.168.0.0', 16, 'private'],
  ['198.18.0.0', 15, 'reserved'],
  ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved'],
].map(([n, p, kind]) => [v4bytes(n), p, kind]);

const V6_BLOCKS = [
  ['64:ff9b:1::', 48, 'private'],
  ['100::', 64, 'reserved'],
  ['2001:db8::', 32, 'documentation'],
  ['2001::', 23, 'reserved'],
  ['3fff::', 20, 'documentation'],
  ['fc00::', 7, 'private'],
  ['fe80::', 10, 'link_local'],
  ['fec0::', 10, 'private'],
  ['ff00::', 8, 'multicast'],
].map(([n, p, kind]) => [v6bytes(n), p, kind]);
const V6 = (s) => v6bytes(s);
const ZERO = V6('::');
const MAPPED = V6('::ffff:0:0');
const NAT64 = V6('64:ff9b::');
const SIX_TO_FOUR = V6('2002::');
const GLOBAL = V6('2000::');

function v4kind(b) {
  for (const [n, p, kind] of V4_BLOCKS) if (inPrefix(b, n, p)) return kind;
  return 'public';
}

// 'public' or what the address is: 'loopback', 'private', 'link_local', 'shared', 'multicast', 'reserved',
// 'documentation', 'unspecified' or 'invalid'. IPv4 inside IPv6 (mapped, NAT64, 6to4) is judged as IPv4.
export function addressKind(ip) {
  const b4 = v4bytes(ip);
  if (b4) return v4kind(b4);
  const b6 = v6bytes(ip);
  if (!b6) return 'invalid';
  if (inPrefix(b6, ZERO, 128)) return 'unspecified';
  if (inPrefix(b6, ZERO, 127)) return 'loopback'; // ::1
  if (inPrefix(b6, ZERO, 96)) return 'reserved'; // the old "IPv4-compatible" addresses
  if (inPrefix(b6, MAPPED, 96) || inPrefix(b6, NAT64, 96)) return v4kind(b6.slice(12));
  if (inPrefix(b6, SIX_TO_FOUR, 16)) return v4kind(b6.slice(2, 6));
  for (const [n, p, kind] of V6_BLOCKS) if (inPrefix(b6, n, p)) return kind;
  return inPrefix(b6, GLOBAL, 3) ? 'public' : 'reserved';
}

function isLoopbackName(host) {
  const h = host.replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  return net.isIP(h) !== 0 && addressKind(h) === 'loopback';
}

// What is wrong with an origin of a new or learned site, or null. `allowLoopback` exists only for the test suite.
export function originProblem(origin, { allowLoopback = false, ownNames = [], ownHostPorts = [] } = {}) {
  let u;
  try {
    u = new URL(origin);
  } catch {
    return 'invalid';
  }
  const host = u.hostname.toLowerCase();
  if (ownNames.includes(host) || ownHostPorts.includes(u.host.toLowerCase())) return 'own_host';
  if (allowLoopback && isLoopbackName(host)) return null;
  if (u.protocol !== 'https:') return 'not_https';
  if (u.port !== '') return 'not_default_port';
  if (net.isIP(host.replace(/^\[|\]$/g, '')) !== 0) return 'ip_address';
  if (host.endsWith('.')) return 'trailing_dot';
  if (LOCAL_SUFFIXES.some((s) => host === s || host.endsWith(`.${s}`))) return 'local_name';
  if (!host.includes('.')) return 'single_label';
  return null;
}

const defaultLookup = (host) => dns.promises.lookup(host, { all: true, verbatim: true });

function withTimeout(promise, ms) {
  let t;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      t = setTimeout(() => reject(new Error('timeout')), ms);
      t.unref?.();
    }),
  ]).finally(() => clearTimeout(t));
}

// The guard for new and learned sites. `own()` returns the doorman's own names and loopback host:ports.
export function createSiteGuard({ allowLoopback = false, own = () => ({ names: [], hostPorts: [] }), lookup = defaultLookup, timeoutMs = LOOKUP_TIMEOUT_MS } = {}) {
  function policy() {
    const o = own() || {};
    return { allowLoopback, ownNames: o.names || [], ownHostPorts: o.hostPorts || [] };
  }

  // Without network: the shape of every origin the site uses.
  function checkShape(site) {
    const p = policy();
    for (const o of site.allowedOrigins) {
      const problem = originProblem(o, p);
      if (problem) throw refused(problem, new URL(o).hostname);
    }
  }

  // With DNS: every host must resolve, and only to public addresses. Returns the addresses to pin the doorman's
  // Chrome to: one per host (IPv4 first), or { literal } for an IP host (test suite only).
  async function resolve(site) {
    checkShape(site);
    const hosts = [...new Set(site.allowedOrigins.map((o) => new URL(o).hostname.toLowerCase()))];
    return Promise.all(
      hosts.map(async (host) => {
        const bare = host.replace(/^\[|\]$/g, '');
        if (net.isIP(bare) !== 0) return { host: bare, literal: true };
        let addrs;
        try {
          addrs = await withTimeout(lookup(host), timeoutMs);
        } catch {
          throw refused('unresolvable', host);
        }
        if (!Array.isArray(addrs) || addrs.length === 0) throw refused('unresolvable', host);
        for (const a of addrs) {
          const kind = addressKind(a.address);
          if (kind === 'public' || (allowLoopback && kind === 'loopback')) continue;
          throw refused('private_address', host, kind);
        }
        const pick = addrs.find((a) => a.family === 4) || addrs[0];
        return { host, address: pick.address, family: pick.family };
      }),
    );
  }

  return { checkShape, resolve };
}

// Chrome's --host-resolver-rules for the doorman's own Chrome: each allowed host goes only to the address that was
// checked, and every other name fails to resolve (MAP * ~NOTFOUND also covers IP literals, hence EXCLUDE for those).
export function hostResolverRules(pins) {
  const rules = pins.map((p) => (p.literal ? `EXCLUDE ${p.host}` : `MAP ${p.host} ${p.family === 6 ? `[${p.address}]` : p.address}`));
  rules.push('MAP * ~NOTFOUND');
  return rules.join(', ');
}

// ---- Learned sites --------------------------------------------------------------------------

function asLearned(site, entry) {
  return Object.freeze({ ...site, source: 'learned', hash: siteHash(site), learnedAt: entry?.learnedAt || null });
}

// dataDir/sites/learned.json: the definitions (no secrets), dates, the proposals of the last 24 hours (for the cap)
// and the history. Directory 700, file 600, written atomically, like the remembered-passwords vault.
export class LearnedSites {
  constructor({ dir, now = () => Date.now(), configSites = new Map() }) {
    this.dir = dir;
    this.file = path.join(dir, 'learned.json');
    this.now = now;
    this.configSites = configSites;
    this.data = { version: VERSION, sites: {}, proposals: [], history: [] };
    this.sites = new Map(); // id -> validated site (frozen, source 'learned')
    this.load();
  }

  load() {
    let raw;
    try {
      raw = fs.readFileSync(this.file, 'utf8');
    } catch (e) {
      if (e.code !== 'ENOENT') logger.warn('learned_sites_unreadable', { code: e.code || null });
      return;
    }
    try {
      const d = JSON.parse(raw);
      if (!d || d.version !== VERSION || !isPlainObject(d.sites)) throw new Error('format');
      this.data = {
        version: VERSION,
        sites: d.sites,
        proposals: Array.isArray(d.proposals) ? d.proposals.filter(Number.isFinite) : [],
        history: Array.isArray(d.history) ? d.history : [],
      };
    } catch {
      // A damaged file is of no use: start from scratch (the next save replaces it).
      logger.warn('learned_sites_invalid', {});
      return;
    }
    const configOrigins = new Set([...this.configSites.values()].map((s) => s.origin));
    for (const [id, e] of Object.entries(this.data.sites)) {
      try {
        const site = asLearned(validateSite(e?.def), e);
        if (site.id !== id) throw new Error('id');
        // A registered site keeps priority: if the owner registered this id or this origin, the learned one is ignored.
        if (this.configSites.has(id) || configOrigins.has(site.origin)) {
          logger.warn('learned_site_shadowed', { site: id });
          continue;
        }
        this.sites.set(id, site);
      } catch {
        logger.warn('learned_site_invalid', { site: String(id).slice(0, 40) });
      }
    }
  }

  save() {
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(this.dir, 0o700);
    const now = this.now();
    this.data.proposals = this.data.proposals.filter((t) => now - t < DAY_MS);
    const tmp = `${this.file}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  get(id) {
    return this.sites.get(id) || null;
  }

  has(id) {
    return Object.hasOwn(this.data.sites, id);
  }

  size() {
    return Object.keys(this.data.sites).length;
  }

  all() {
    return [...this.sites.values()];
  }

  list() {
    return this.all().map((s) => ({
      id: s.id,
      name: s.name,
      origin: s.origin,
      learnedAt: this.data.sites[s.id]?.learnedAt || null,
      lastUsedAt: this.data.sites[s.id]?.lastUsedAt || null,
    }));
  }

  proposalsLast24h() {
    const now = this.now();
    return this.data.proposals.filter((t) => now - t < DAY_MS).length;
  }

  // A new-site request was created: it counts towards the cap and goes to the history (who proposed what).
  noteProposal(site, { requestId = null, changed = false } = {}) {
    this.data.proposals.push(this.now());
    this.log({
      type: changed ? 'changed' : 'proposed',
      site: site.id,
      origin: site.origin,
      others: site.allowedOrigins.filter((o) => o !== site.origin),
      by: 'agent',
      req: requestId,
    });
    this.save();
  }

  // The owner approved it and the sign-in ended well: it is saved (or replaces the previous definition).
  learn(def, { requestId = null } = {}) {
    const site = validateSite(def);
    const prev = this.sites.get(site.id);
    const now = this.now();
    const entry = { def, learnedAt: now, lastUsedAt: now, req: requestId };
    const learned = asLearned(site, entry);
    this.data.sites[site.id] = entry;
    this.sites.set(site.id, learned);
    this.log({ type: 'learned', site: site.id, origin: site.origin, req: requestId });
    this.save();
    return { site: learned, replaced: Boolean(prev && prev.hash !== learned.hash) };
  }

  noteOutcome(site, { state, code = null, requestId = null }) {
    this.log({ type: 'not_learned', site: site.id, origin: site.origin, state, code, req: requestId });
    this.save();
  }

  touch(id) {
    const e = this.data.sites[id];
    if (!e) return;
    e.lastUsedAt = this.now();
    this.save();
  }

  forget(id, by) {
    if (!this.has(id)) return false;
    const origin = this.sites.get(id)?.origin || null;
    delete this.data.sites[id];
    this.sites.delete(id);
    this.log({ type: 'forgotten', site: id, origin, by });
    this.save();
    return true;
  }

  log(entry) {
    const e = { at: this.now() };
    for (const [k, v] of Object.entries(entry)) if (v !== null && v !== undefined) e[k] = v;
    this.data.history.push(e);
    if (this.data.history.length > MAX_HISTORY) this.data.history.splice(0, this.data.history.length - MAX_HISTORY);
  }

  history(limit = 50) {
    return this.data.history.slice(-limit).reverse();
  }
}

// ---- The feature --------------------------------------------------------------------------

export function createNewSites({ cfg, dir, allowLoopback = false, own, lookup, now } = {}) {
  const learned = new LearnedSites({ dir, now, configSites: cfg.sites });
  const guard = createSiteGuard({ allowLoopback, own, lookup });
  const maxPerDay = cfg.newSites.maxPerDay;

  // From the agent's proposal to the site the request will use. Throws bad_new_site (400), site_registered or
  // origin_registered (409, with the registered id), too_many_learned_sites (409) or site_address_refused (403).
  // Already learned with the same definition: { known: true } and the request is an ordinary one.
  function prepare(raw, siteField) {
    const def = proposalDefinition(raw);
    if (siteField !== undefined && siteField !== def.id) throw badNewSite('"site" and new_site.id differ');
    let site;
    try {
      site = validateSite(def);
    } catch (err) {
      throw badNewSite(String(err?.message || err).replace(/^invalid config: /, ''));
    }
    if (cfg.sites.has(site.id)) throw new DoormanError('site_registered', 409, { site: site.id });
    const sameOrigin = [...cfg.sites.values()].find((s) => s.origin === site.origin);
    if (sameOrigin) throw new DoormanError('origin_registered', 409, { site: sameOrigin.id });
    guard.checkShape(site);
    const hash = siteHash(site);
    const existing = learned.get(site.id);
    if (existing && existing.hash === hash) return { site: existing, known: true, proposal: null };
    if (!learned.has(site.id) && learned.size() >= MAX_LEARNED) throw new DoormanError('too_many_learned_sites', 409);
    return {
      site: Object.freeze({ ...site, source: 'proposed', hash }),
      known: false,
      proposal: { def, hash, changed: learned.has(site.id), previousOrigin: existing?.origin || null },
    };
  }

  const leftToday = () => Math.max(0, maxPerDay - learned.proposalsLast24h());
  return { learned, guard, prepare, leftToday, maxPerDay };
}

// When a request closes (store.beforeFinish), before its final state is published: a new site that signed in well is
// learned (and the result says so); one that didn't goes to the history with how it ended. Learning forgets any
// password remembered under that id: "Remember" is offered from the next sign-in on, for the definition just approved.
export function finishNewSite(newSites, vault, req, state, extra) {
  const ok = state === 'delivered' || state === 'completed';
  const requestId = req.id.slice(-6);
  if (!req.proposal) {
    if (ok && req.site.source === 'learned') newSites.learned.touch(req.site.id);
    return;
  }
  if (!ok) {
    newSites.learned.noteOutcome(req.site, { state, code: extra.error?.code || null, requestId });
    logger.info('new_site_not_learned', { request_id: req.id, site: req.site.id, state });
    return;
  }
  newSites.learned.learn(req.proposal.def, { requestId });
  if (vault?.has(req.site.id)) vault.forget(req.site.id, 'site_changed');
  if (vault && req.deviceHash) vault.trustDevice(req.deviceHash);
  extra.result = { ...(extra.result || {}), learned: true };
  logger.info('new_site_learned', { request_id: req.id, site: req.site.id, origin: req.site.origin });
}
