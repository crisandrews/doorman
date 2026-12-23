// Loads and validates the configuration and the site registry. Only the sites registered here can
// receive credentials: the agent can never pass an arbitrary URL. The one exception is opt-in (newSites.enabled): the
// agent may propose a site definition, which the owner approves on the phone and the doorman then keeps in its data
// directory, never here (src/newsites.js).
import fs from 'node:fs';
import path from 'node:path';
import { isLoopbackHost } from './util.js';
import { RUT_FORMATS } from './rut.js';
import { INPUT_MODES, USERNAME_KINDS } from './fields.js';
import { DEFAULT_AGENT_NAME, DEFAULT_LOCALE, LOCALES } from './i18n.js';

const SITE_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
const ACTION_ID = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
const STORAGE_KEY = /^[\x21-\x7e]{1,128}$/; // visible ASCII, no spaces
// Language of the doorman's own Chrome (BCP 47 tag such as "en-US" or "es-CL").
const BROWSER_LOCALE = /^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8}){0,4}$/;
export const DEFAULT_BROWSER_LOCALE = 'en-US';

function fail(msg) {
  throw new Error(`invalid config: ${msg}`);
}

function checkOrigin(value, where) {
  let u;
  try {
    u = new URL(value);
  } catch {
    fail(`${where}: invalid origin`);
  }
  if (u.origin !== value) fail(`${where}: must be an exact origin (scheme://host[:port]) with no path`);
  if (u.protocol === 'https:') return u.origin;
  if (u.protocol === 'http:' && isLoopbackHost(u.hostname)) return u.origin;
  fail(`${where}: https only (http is allowed only for test sites on loopback)`);
}

function checkPath(value, where) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//')) fail(`${where}: path must start with "/"`);
  return value;
}

function checkSelector(value, where, required) {
  if (value == null) {
    if (required) fail(`${where}: selector required`);
    return null;
  }
  if (typeof value !== 'string' || !value.trim() || value.length > 300) fail(`${where}: invalid selector`);
  return value;
}

export function validateSite(raw) {
  if (!raw || typeof raw !== 'object') fail('empty site');
  if (!SITE_ID.test(raw.id || '')) fail(`site "${raw.id}": invalid id`);
  const where = `site ${raw.id}`;
  const origin = checkOrigin(raw.origin, `${where}.origin`);
  const allowedOrigins = [origin, ...(raw.allowedOrigins || []).map((o, i) => checkOrigin(o, `${where}.allowedOrigins[${i}]`))];
  // Session kept in localStorage (SPA with a token): only these keys and only from this exact origin.
  let sessionLocalStorage = null;
  if (raw.sessionLocalStorage != null) {
    const ls = raw.sessionLocalStorage;
    if (typeof ls !== 'object' || Array.isArray(ls)) fail(`${where}.sessionLocalStorage: must be {"origin", "keys"}`);
    const lsOrigin = checkOrigin(ls.origin || origin, `${where}.sessionLocalStorage.origin`);
    if (!allowedOrigins.includes(lsOrigin)) fail(`${where}.sessionLocalStorage.origin must be the site's origin or one of allowedOrigins`);
    if (!Array.isArray(ls.keys) || ls.keys.length === 0 || ls.keys.length > 10) fail(`${where}.sessionLocalStorage.keys: a list of 1 to 10 keys`);
    for (const k of ls.keys) if (typeof k !== 'string' || !STORAGE_KEY.test(k)) fail(`${where}: invalid localStorage key`);
    sessionLocalStorage = Object.freeze({ origin: lsOrigin, keys: Object.freeze([...new Set(ls.keys)]) });
  }
  // A path that is only reachable with an open session (e.g. "/go/" in an app that signs in through Auth0): reaching
  // it, on the site's origin, counts as "signed in". Never "/" nor anything that contains the login page.
  let successPath = null;
  if (raw.successPath != null) {
    successPath = checkPath(raw.successPath, `${where}.successPath`);
    if (successPath === '/') fail(`${where}.successPath: cannot be "/" (any page would count as success)`);
    if (checkPath(raw.loginPath || '/', `${where}.loginPath`).startsWith(successPath)) fail(`${where}.successPath cannot contain the login page`);
  }
  const sel = raw.selectors || {};
  const selectors = {
    username: checkSelector(sel.username, `${where}.selectors.username`, true),
    password: checkSelector(sel.password, `${where}.selectors.password`, true),
    submit: checkSelector(sel.submit, `${where}.selectors.submit`, true),
    // With sessionLocalStorage or successPath, those also count as "signed in".
    success: checkSelector(sel.success, `${where}.selectors.success`, !sessionLocalStorage && !successPath),
    error: checkSelector(sel.error, `${where}.selectors.error`, false),
    otp: checkSelector(sel.otp, `${where}.selectors.otp`, false),
    otpSubmit: checkSelector(sel.otpSubmit, `${where}.selectors.otpSubmit`, false),
  };
  if (selectors.otp && !selectors.otpSubmit) fail(`${where}: otp requires otpSubmit`);
  // Session cookies to hand over: "name" (from the site's host) or {"origin", "name"} for a cookie of another
  // allowed origin (an Auth0 session lives on its own domain). They end up as {host, name}.
  const rawCookies = raw.sessionCookies == null ? [] : raw.sessionCookies;
  if (!Array.isArray(rawCookies)) fail(`${where}: sessionCookies must be a list`);
  if (rawCookies.length === 0 && !sessionLocalStorage) fail(`${where}: sessionCookies must list the session cookies to hand over (or use sessionLocalStorage)`);
  const siteHost = new URL(origin).hostname.toLowerCase();
  const sessionCookies = rawCookies.map((c, i) => {
    if (typeof c === 'string') {
      if (!COOKIE_NAME.test(c)) fail(`${where}: invalid cookie name`);
      return Object.freeze({ host: siteHost, name: c });
    }
    if (!c || typeof c !== 'object' || Array.isArray(c)) fail(`${where}.sessionCookies[${i}]: must be "name" or {"origin", "name"}`);
    const o = checkOrigin(c.origin, `${where}.sessionCookies[${i}].origin`);
    if (!allowedOrigins.includes(o)) fail(`${where}.sessionCookies[${i}].origin must be the site's origin or one of allowedOrigins`);
    if (typeof c.name !== 'string' || !COOKIE_NAME.test(c.name)) fail(`${where}: invalid cookie name`);
    return Object.freeze({ host: new URL(o).hostname.toLowerCase(), name: c.name });
  });
  // Fields: the username kind (how it is asked for, validated and typed; see fields.js), the RUT format the site
  // expects and the input mode: 'fill' sets the value at once; 'type' types it, so the site's input mask runs.
  const usernameKind = raw.usernameKind == null ? 'text' : raw.usernameKind;
  if (!USERNAME_KINDS.includes(usernameKind)) fail(`${where}.usernameKind: must be ${USERNAME_KINDS.join(', ')}`);
  if (raw.rutFormat != null && usernameKind !== 'rut') fail(`${where}.rutFormat only applies with usernameKind "rut"`);
  if (raw.rutFormat != null && !RUT_FORMATS.includes(raw.rutFormat)) fail(`${where}.rutFormat: must be ${RUT_FORMATS.join(', ')}`);
  const inputMode = raw.inputMode == null ? 'fill' : raw.inputMode;
  if (!INPUT_MODES.includes(inputMode)) fail(`${where}.inputMode: must be ${INPUT_MODES.join(' or ')}`);
  const actions = {};
  for (const [name, a] of Object.entries(raw.actions || {})) {
    if (!ACTION_ID.test(name)) fail(`${where}: invalid action "${name}"`);
    if (!a || typeof a !== 'object' || !a.extract || typeof a.extract !== 'object') fail(`${where}.actions.${name}: missing extract`);
    const extract = {};
    for (const [k, s] of Object.entries(a.extract)) {
      if (!ACTION_ID.test(k)) fail(`${where}.actions.${name}: invalid field "${k}"`);
      extract[k] = checkSelector(s, `${where}.actions.${name}.extract.${k}`, true);
    }
    actions[name] = Object.freeze({ path: checkPath(a.path, `${where}.actions.${name}.path`), extract: Object.freeze(extract) });
  }
  // "Remember on this Mac" (when enabled in the global configuration): a site can opt out with false.
  if (raw.remember != null && typeof raw.remember !== 'boolean') fail(`${where}.remember: must be true or false`);
  return Object.freeze({
    id: raw.id,
    name: typeof raw.name === 'string' && raw.name.length <= 80 ? raw.name : raw.id,
    origin,
    allowedOrigins: Object.freeze([...new Set(allowedOrigins)]),
    loginPath: checkPath(raw.loginPath || '/', `${where}.loginPath`),
    landingPath: raw.landingPath ? checkPath(raw.landingPath, `${where}.landingPath`) : null,
    selectors: Object.freeze(selectors),
    sessionCookies: Object.freeze(sessionCookies),
    sessionLocalStorage,
    successPath,
    usernameKind,
    rutFormat: usernameKind === 'rut' ? raw.rutFormat || 'dots' : null,
    inputMode,
    allowUsernameInPage: raw.allowUsernameInPage === true,
    remember: raw.remember !== false,
    actions: Object.freeze(actions),
  });
}

// The agent's name as it reads on the approval page ("Test Agent wants to sign in to…").
const AGENT_NAME = /^[\p{L}\p{N}][\p{L}\p{N} ._'-]{0,39}$/u;
const intIn = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;

function checkLoopbackBind(host, where) {
  if (!isLoopbackHost(host)) fail(`${where}: only loopback (127.0.0.1) is allowed`);
  return host;
}

export function loadConfig(file) {
  const abs = path.resolve(file);
  const raw = JSON.parse(fs.readFileSync(abs, 'utf8'));
  const base = path.dirname(abs);
  const cfg = {
    dataDir: path.resolve(base, raw.dataDir || './data'),
    api: { host: '127.0.0.1', port: 8711, ...(raw.api || {}) },
    approval: {
      host: '127.0.0.1',
      port: 8712,
      publicBaseUrl: null,
      allowedHosts: [],
      ttlSeconds: 300,
      otpTimeoutSeconds: 180,
      waitForStepSeconds: 40,
      secureCookies: false,
      requireTailscaleLogin: null,
      // Preview: when the request is created, the doorman opens the site's login page (typing nothing) and the
      // approval page shows what it looks like, waiting up to 4 s for it to be ready.
      preview: true,
      ...(raw.approval || {}),
    },
    // Language of the doorman's pages (approval, progress, code, history): "en" (default) or "es".
    ui: { locale: DEFAULT_LOCALE, ...(raw.ui || {}) },
    // Without agent.name, the language's generic name ("the agent", "el agente"): set further below.
    agent: { name: null, ...(raw.agent || {}) },
    // "Remember on this Mac": off unless the configuration turns it on. See src/remember.js.
    remember: { enabled: false, maxAutoPerDay: 10, deviceDays: 180, ...(raw.remember || {}) },
    // Sites the owner adds from the phone: off unless the configuration turns it on. See src/newsites.js.
    newSites: { enabled: false, maxPerDay: 5, ...(raw.newSites || {}) },
    target: { cdpUrl: null, denyPorts: [], ...(raw.target || {}) },
    // browser.locale: language of the doorman's own Chrome while it signs in (navigator.language and Accept-Language).
    browser: {
      executablePath: null,
      keepProfileForInspection: false,
      stepTimeoutSeconds: 20,
      outcomeTimeoutSeconds: 60,
      locale: DEFAULT_BROWSER_LOCALE,
      ...(raw.browser || {}),
    },
    checks: { screenshotOcr: 'required', ...(raw.checks || {}) },
    limits: { maxActiveRequests: 3, ...(raw.limits || {}) },
    agentTokenFile: raw.agentTokenFile ? path.resolve(base, raw.agentTokenFile) : null,
    sites: new Map(),
  };
  if (cfg.approval.publicBaseUrl !== null) {
    if (/[<>]/.test(String(cfg.approval.publicBaseUrl))) fail('approval.publicBaseUrl has unreplaced <...> placeholders');
    let u;
    try {
      u = new URL(cfg.approval.publicBaseUrl);
    } catch {
      fail('approval.publicBaseUrl is not a valid URL');
    }
    if (u.protocol !== 'https:' || /[<>]/.test(cfg.approval.publicBaseUrl)) fail('approval.publicBaseUrl must be https, with no <...> placeholders');
    if (!cfg.approval.secureCookies) fail('approval.secureCookies must be true when publicBaseUrl is set (https)');
  }
  for (const h of cfg.approval.allowedHosts || []) if (/[<>]/.test(h)) fail('approval.allowedHosts has unreplaced <...> placeholders');
  if (cfg.approval.requireTailscaleLogin && /[<>]/.test(cfg.approval.requireTailscaleLogin)) fail('approval.requireTailscaleLogin has unreplaced <...> placeholders');
  checkLoopbackBind(cfg.api.host, 'api.host');
  checkLoopbackBind(cfg.approval.host, 'approval.host');
  if (!['required', 'best-effort', 'off'].includes(cfg.checks.screenshotOcr)) fail('checks.screenshotOcr: must be "required", "best-effort" or "off"');
  if (cfg.approval.ttlSeconds <= 0 || cfg.approval.ttlSeconds > 900) fail('approval.ttlSeconds must be between 1 and 900');
  if (typeof cfg.approval.preview !== 'boolean') fail('approval.preview must be true or false');
  if (!LOCALES.includes(cfg.ui.locale)) fail(`ui.locale: must be ${LOCALES.map((l) => `"${l}"`).join(' or ')}`);
  if (cfg.agent.name == null) cfg.agent.name = DEFAULT_AGENT_NAME[cfg.ui.locale];
  if (typeof cfg.agent.name !== 'string' || !AGENT_NAME.test(cfg.agent.name.trim())) fail('agent.name: 1 to 40 letters, digits, spaces or . _ \' -');
  cfg.agent.name = cfg.agent.name.trim();
  if (typeof cfg.remember.enabled !== 'boolean') fail('remember.enabled must be true or false');
  if (!intIn(cfg.remember.maxAutoPerDay, 1, 50)) fail('remember.maxAutoPerDay: integer from 1 to 50');
  if (!intIn(cfg.remember.deviceDays, 1, 400)) fail('remember.deviceDays: integer from 1 to 400');
  if (typeof cfg.newSites.enabled !== 'boolean') fail('newSites.enabled must be true or false');
  if (!intIn(cfg.newSites.maxPerDay, 1, 20)) fail('newSites.maxPerDay: integer from 1 to 20');
  const badLocale = () => fail('browser.locale: must be a language tag such as "en-US" or "es-CL"');
  if (typeof cfg.browser.locale !== 'string' || !BROWSER_LOCALE.test(cfg.browser.locale)) badLocale();
  try {
    cfg.browser.locale = Intl.getCanonicalLocales(cfg.browser.locale)[0];
  } catch {
    badLocale();
  }
  if (cfg.target.cdpUrl) {
    let u;
    try {
      u = new URL(cfg.target.cdpUrl);
    } catch {
      fail('target.cdpUrl is not a valid URL');
    }
    if (!isLoopbackHost(u.hostname) || u.protocol !== 'http:') fail('target.cdpUrl must be http://127.0.0.1:<port>');
    if ((cfg.target.denyPorts || []).map(Number).includes(Number(u.port))) fail('target.cdpUrl uses a port forbidden by target.denyPorts');
  }
  for (const s of raw.sites || []) {
    const site = validateSite(s);
    if (cfg.sites.has(site.id)) fail(`duplicate site ${site.id}`);
    cfg.sites.set(site.id, site);
  }
  return cfg;
}
