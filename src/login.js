// Headless sign-in with the doorman's OWN Chrome: a separate process, its own profile inside dataDir/tmp and control
// over a pipe (no debugging port). The session runs in an "off-the-record" context: Chrome doesn't persist forms,
// history, cache or cookies to disk.
// Before delivering anything it checks that the secrets don't show up in the DOM, URLs, storage, cookies, screenshots
// (OCR in memory), logs or files.
import fs from 'node:fs';
import path from 'node:path';
import { loadPlaywright, chromeExecutable } from './pw.js';
import { logger, guardSecrets } from './log.js';
import { DoormanError, originOf, sleep } from './util.js';
import { buildSecrets, forBrowser, scanText, scanDir, scanOcr, applyPolicy } from './leakscan.js';
import { ocrAvailable, ocrPng } from './ocr.js';
import { injectCookies, injectLocalStorage } from './cdp.js';
import { usernameKindOf } from './fields.js';
import { hostResolverRules, needsAddressGuard } from './newsites.js';

const CHROME_ARGS = [
  '--disable-breakpad',
  '--disable-crash-reporter',
  '--disable-sync',
  '--disable-background-networking',
  '--disable-component-update',
  '--disable-domain-reliability',
  '--disable-client-side-phishing-detection',
  '--no-first-run',
  '--no-default-browser-check',
];

// Starts the doorman's own Chrome (headless, controlled over a pipe). It doesn't hide that it is automated
// (navigator.webdriver stays true): evading bot detection is off limits. Used by the sign-in and by
// scripts/test-chrome-service.js, so the pre-install check exercises exactly the same launch.
export function launchDoormanChrome({ cfg, tmpDir, extraArgs = [] }) {
  const { chromium } = loadPlaywright();
  return chromium.launch({
    executablePath: chromeExecutable(cfg.browser.executablePath),
    headless: true,
    args: [...CHROME_ARGS, ...extraArgs],
    env: { HOME: process.env.HOME || '/tmp', TMPDIR: tmpDir, PATH: '/usr/bin:/bin' },
  });
}

// A site the owner added from the phone (src/newsites.js): its hosts must resolve only to public addresses, and the
// doorman's Chrome is pinned to the addresses just checked (any other name fails to resolve). Registered sites: null.
async function addressPins(site, guard) {
  if (!needsAddressGuard(site)) return null;
  if (!guard) throw new DoormanError('site_address_refused');
  return guard.resolve(site);
}

const pinnedArgs = (pins) => (pins ? [`--host-resolver-rules=${hostResolverRules(pins)}`] : []);

function makeAllowedCheck(site) {
  const allowed = new Set(site.allowedOrigins);
  return {
    allowed,
    isAllowed: (url) => allowed.has(originOf(url)),
    assert: (url) => {
      if (!allowed.has(originOf(url))) throw new DoormanError('origin_mismatch');
    },
  };
}

async function visible(page, selector) {
  try {
    return await page.locator(selector).first().isVisible();
  } catch {
    return false;
  }
}

async function gotoChecked(page, url, origins, timeout) {
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
  } catch {
    if (page.url() !== 'about:blank' && !origins.isAllowed(page.url())) throw new DoormanError('origin_mismatch');
    throw new DoormanError('navigation_failed');
  }
  origins.assert(page.url());
}

// The page must be on the registered origin and the form must submit to an allowed origin.
async function assertFormTarget(page, fieldSelector, submitSelector, origins, timeout) {
  const field = page.locator(fieldSelector).first();
  await field.waitFor({ state: 'visible', timeout });
  origins.assert(page.url());
  const info = await field.evaluate((el) => ({
    topLevel: window.top === window,
    action: el.form ? el.form.action : null,
  }));
  if (!info.topLevel) throw new DoormanError('field_in_frame');
  if (info.action && !origins.isAllowed(info.action)) throw new DoormanError('form_action_mismatch');
  if (submitSelector) {
    const formAction = await page
      .locator(submitSelector)
      .first()
      .evaluate((b) => (b.formAction ? b.formAction : null))
      .catch(() => null);
    if (formAction && !origins.isAllowed(formAction)) throw new DoormanError('form_action_mismatch');
  }
}

// Many pages only wire up the button on window.onload (some Auth0 pages, for example): an earlier click does nothing,
// with no error or navigation, and the sign-in ends in login_timeout. Before touching a form, wait for the full load
// and a moment without network activity (what the page requests while loading), with a cap.
async function settle(page, timeout) {
  await page.waitForLoadState('load', { timeout }).catch(() => {});
  await page.waitForLoadState('networkidle', { timeout: Math.min(timeout, 5000) }).catch(() => {});
}

async function clickAndSettle(page, submitSelector, fieldSelector, timeout) {
  let navigated = false;
  const onNav = (f) => {
    if (f === page.mainFrame()) navigated = true;
  };
  page.on('framenavigated', onNav);
  try {
    await page.locator(submitSelector).first().click({ timeout });
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline && !navigated) {
      if (!(await visible(page, fieldSelector))) break;
      await sleep(150);
    }
    await page.waitForLoadState('domcontentloaded', { timeout }).catch(() => {});
  } finally {
    page.off('framenavigated', onNav);
  }
}

// Sites with the session in localStorage: are the registered keys already in that origin's page?
// Only a boolean comes back: the values never leave the page.
async function storageReady(page, site) {
  const ls = site.sessionLocalStorage;
  if (!ls || originOf(page.url()) !== ls.origin) return false;
  try {
    return await page.evaluate((keys) => keys.every((k) => window.localStorage.getItem(k) !== null), [...ls.keys]);
  } catch {
    return false;
  }
}

// Is the page on the path that is only reachable with a session (successPath), on the site's origin?
function atSuccessPath(page, site) {
  if (!site.successPath) return false;
  try {
    const u = new URL(page.url());
    return u.origin === site.origin && u.pathname.startsWith(site.successPath);
  } catch {
    return false;
  }
}

async function waitOutcome(page, site, origins, timeout) {
  const sel = site.selectors;
  const deadline = Date.now() + timeout;
  let atPathSince = 0; // an SPA may pass through that path for an instant and go back to the login: require 1.5 s there
  while (Date.now() < deadline) {
    origins.assert(page.url());
    if (sel.success && (await visible(page, sel.success))) return 'success';
    if (await storageReady(page, site)) return 'success';
    if (atSuccessPath(page, site)) {
      if (!atPathSince) atPathSince = Date.now();
      else if (Date.now() - atPathSince >= 1500) return 'success';
    } else {
      atPathSince = 0;
    }
    if (sel.otp && (await visible(page, sel.otp))) return 'otp';
    if (sel.error && (await visible(page, sel.error))) return 'error';
    await sleep(200);
  }
  return 'timeout';
}

// Diagnostics for a sign-in that didn't finish: only the page's structure (URL without the query, title, visible
// fields and buttons by type/id/name, localStorage key names, navigation and blocked origins). Never values or
// texts. If a secret shows up anyway, nothing is kept.
async function diagnose(page, site, { blockedOrigins, navUrls, browserSecrets }) {
  const pathOf = (u) => {
    try {
      const x = new URL(u);
      return x.protocol === 'http:' || x.protocol === 'https:' ? x.origin + x.pathname : x.protocol;
    } catch {
      return 'invalid';
    }
  };
  const visibleSel = {};
  for (const [k, sel] of Object.entries(site.selectors || {})) {
    if (typeof sel === 'string' && sel) visibleSel[k] = await visible(page, sel);
  }
  let dom = {};
  try {
    dom = await page.evaluate(() => {
      const shown = (e) => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
      const desc = (e) =>
        [e.tagName.toLowerCase(), e.getAttribute('type') || '', e.id ? '#' + e.id : '', e.getAttribute('name') ? '[' + e.getAttribute('name') + ']' : '']
          .filter(Boolean)
          .join(' ')
          .slice(0, 80);
      let keys = [];
      try {
        keys = Object.keys(window.localStorage).slice(0, 20).map((k) => k.slice(0, 80));
      } catch {}
      return {
        title: (document.title || '').slice(0, 80),
        inputs: [...document.querySelectorAll('input,select,textarea')].filter(shown).slice(0, 12).map(desc),
        buttons: [...document.querySelectorAll('button,[role=button],input[type=submit]')].filter(shown).slice(0, 8).map(desc),
        frames: window.frames.length,
        storage_keys: keys,
      };
    });
  } catch {}
  // Cookies of the doorman's browser: only "name@domain", never values (to tell which one is the session cookie).
  let cookies = [];
  try {
    cookies = [...new Set((await page.context().cookies()).map((c) => `${c.name}@${String(c.domain || '').replace(/^\./, '')}`))].slice(0, 30);
  } catch {}
  const diag = {
    url: pathOf(page.url()),
    ...dom,
    visible: visibleSel,
    cookies,
    nav: [...new Set(navUrls.map(pathOf))].slice(-10),
    blocked_origins: [...blockedOrigins].slice(0, 15),
  };
  if (scanText(JSON.stringify(diag), browserSecrets, 'diag').length > 0) return { redacted: 'secret_in_diag' };
  return diag;
}

// A context of the doorman's Chrome whose network traffic may only go to the site's registered origins. Everything
// else is blocked and noted; if a blocked request carried the password or the username, it counts as an exfiltration
// attempt.
async function restrictedContext(browser, origins, { blockedOrigins, requestUrls, exfilFindings, browserSecrets, locale }) {
  const context = await browser.newContext({
    acceptDownloads: false,
    serviceWorkers: 'block',
    viewport: { width: 1280, height: 900 },
    locale,
  });
  await context.route('**/*', (route) => {
    const request = route.request();
    const url = request.url();
    requestUrls.push(url);
    if (origins.isAllowed(url)) return route.continue();
    blockedOrigins.add(originOf(url) || 'opaque');
    let body = '';
    try {
      body = request.postData() || '';
    } catch {
      body = '';
    }
    exfilFindings.push(...scanText(`${url}\n${body}`, browserSecrets, 'exfil_attempt'));
    return route.abort('blockedbyclient');
  });
  await context.routeWebSocket(/.*/, (ws) => {
    const asHttp = ws.url().replace(/^ws/, 'http');
    if (origins.isAllowed(asHttp)) {
      ws.connectToServer();
    } else {
      blockedOrigins.add(originOf(asHttp) || 'opaque');
      ws.close();
    }
  });
  return context;
}

// Preview for the approval page, before approving: the doorman's Chrome opens the registered site's login page with
// the same restricted network, checks the origin and the form's target, waits for the load and takes a screenshot. It
// types nothing and there are no secrets to check yet: the context is new, without cookies. The screenshot stays in
// memory (req.shots.preview) together with the real address the page ended up at, which the form shows.
export async function runPreview({ req, cfg, guard = null }) {
  if (req.abort.signal.aborted) return;
  const site = req.site;
  const timeout = cfg.browser.stepTimeoutSeconds * 1000;
  const origins = makeAllowedCheck(site);
  const ac = new AbortController();
  req.previewAbort = ac;
  req.previewPending = true;
  let browser = null;
  let shot;
  try {
    const pins = await addressPins(site, guard);
    if (ac.signal.aborted) throw new DoormanError('aborted');
    browser = await launchDoormanChrome({ cfg, tmpDir: path.join(cfg.dataDir, 'tmp'), extraArgs: pinnedArgs(pins) });
    const browserRef = browser;
    ac.signal.addEventListener('abort', () => browserRef.close().catch(() => {}), { once: true });
    if (ac.signal.aborted) throw new DoormanError('aborted');
    const context = await restrictedContext(browser, origins, { blockedOrigins: new Set(), requestUrls: [], exfilFindings: [], browserSecrets: [], locale: cfg.browser.locale });
    const page = await context.newPage();
    await gotoChecked(page, site.origin + site.loginPath, origins, timeout);
    await assertFormTarget(page, site.selectors.password, site.selectors.submit, origins, timeout);
    await settle(page, timeout);
    origins.assert(page.url());
    const clip = await loginClip(page, site);
    const jpeg = await page.screenshot({ type: 'jpeg', quality: 70, animations: 'disabled', caret: 'hide', timeout: 10000, ...(clip ? { clip } : {}) });
    shot = { jpeg, host: new URL(page.url()).host };
  } catch (err) {
    shot = { omitted: err instanceof DoormanError ? err.code : err?.name === 'TimeoutError' ? 'site_timeout' : 'preview_failed' };
  }
  // The screenshot first (the approval page may be waiting for it), then the browser is closed.
  if (!ac.signal.aborted) req.shots.preview = shot;
  req.previewPending = false;
  req.events.emit('shot', 'preview');
  if (browser) await browser.close().catch(() => {});
  req.previewAbort = null;
  if (!ac.signal.aborted) logger.info('preview', { request_id: req.id, site: site.id, ok: Boolean(shot.jpeg), code: shot.omitted || undefined });
}

// Collects what a page exposes (all of its frames) and checks it.
async function inspectPage(page, secrets, { ocrMode }) {
  const findings = [];
  findings.push(...scanText(page.url(), secrets, 'url'));
  for (const frame of page.frames()) {
    let s;
    try {
      s = await frame.evaluate(() => {
        const out = { html: '', text: '', values: [], pseudo: [], name: '', state: '', ls: [], ss: [] };
        try {
          out.html = document.documentElement ? document.documentElement.outerHTML : '';
        } catch {}
        try {
          // innerText (what is visible) + textContent (includes hidden elements and scripts)
          out.text = (document.body ? document.body.innerText : '') + '\n' + (document.documentElement ? document.documentElement.textContent : '');
        } catch {}
        try {
          out.values = [...document.querySelectorAll('input,textarea,select')].map((e) => e.value);
        } catch {}
        try {
          const all = [...document.querySelectorAll('*')].slice(0, 5000);
          for (const el of all) {
            if (el.shadowRoot) out.html += '\n' + el.shadowRoot.innerHTML;
            for (const p of ['::before', '::after']) {
              const c = getComputedStyle(el, p).content;
              if (c && c !== 'none' && c !== 'normal') out.pseudo.push(c);
            }
          }
        } catch {}
        try {
          out.name = String(window.name || '');
        } catch {}
        try {
          out.state = JSON.stringify(history.state);
        } catch {}
        try {
          for (let i = 0; i < localStorage.length; i++) {
            const k = localStorage.key(i);
            out.ls.push(k + '=' + localStorage.getItem(k));
          }
        } catch {}
        try {
          for (let i = 0; i < sessionStorage.length; i++) {
            const k = sessionStorage.key(i);
            out.ss.push(k + '=' + sessionStorage.getItem(k));
          }
        } catch {}
        return out;
      });
    } catch {
      findings.push({ where: 'dom', secret: 'n/a', variant: 'frame_unreadable' });
      continue;
    }
    findings.push(...scanText(frame.url(), secrets, 'url'));
    findings.push(...scanText([s.html, s.text, s.values.join('\n'), s.pseudo.join('\n')].join('\n'), secrets, 'dom'));
    findings.push(...scanText(`${s.name}\n${s.state}`, secrets, 'window_state'));
    findings.push(...scanText(s.ls.join('\n'), secrets, 'localStorage'));
    findings.push(...scanText(s.ss.join('\n'), secrets, 'sessionStorage'));
  }
  if (ocrMode !== 'off') {
    if (!ocrAvailable()) {
      if (ocrMode === 'required') findings.push({ where: 'screenshot', secret: 'n/a', variant: 'ocr_unavailable' });
    } else {
      try {
        // Screenshot in memory: never written to disk and discarded after the OCR.
        let png = await page.screenshot({ fullPage: true, type: 'png', animations: 'disabled', caret: 'hide', timeout: 15000 });
        const text = await ocrPng(png);
        png = null;
        findings.push(...scanOcr(text, secrets, 'screenshot'));
      } catch {
        if (ocrMode === 'required') findings.push({ where: 'screenshot', secret: 'n/a', variant: 'ocr_failed' });
      }
    }
  }
  return findings;
}

const READBACK_SETTLE_MS = 120; // so the site's input mask gets to run before the field is read back

function inputMismatch(field) {
  const err = new DoormanError('input_mismatch');
  err.field = field; // only the field's name ('username' or 'password'), never its value
  return err;
}

// 'fill' sets the value at once; 'type' types it key by key, so the site's input mask runs.
async function enterValue(field, value, mode, timeout) {
  if (mode === 'type') {
    await field.fill('', { timeout });
    await field.pressSequentially(value, { delay: 20, timeout });
  } else {
    await field.fill(value, { timeout });
  }
}

// Types and reads back. If the site changed what was typed (a mask that formats twice, cuts it or drops the K), it
// clears the field and types once more in the other mode; if it still differs, input_mismatch BEFORE submitting. The
// value read back is compared in memory: it is never logged or returned.
async function enterChecked(field, value, mode, check, name, req, timeout) {
  await enterValue(field, value, mode, timeout);
  await sleep(READBACK_SETTLE_MS);
  if (await check()) return;
  const other = mode === 'type' ? 'fill' : 'type';
  logger.info('input_retry', { request_id: req.id, field: name, mode: other });
  await field.fill('', { timeout });
  await enterValue(field, value, other, timeout);
  await sleep(READBACK_SETTLE_MS);
  if (!(await check())) throw inputMismatch(name);
}

// A crop around the login form (with a margin on top for the logo or the title), so the screenshot is readable on the
// phone: the page loads in a desktop-size window and the whole page looks tiny. Viewport coordinates (those of a
// screenshot without fullPage). If the form isn't in view, or the crop would cover almost the whole window: null, and
// the screenshot is taken whole.
const CLIP = { top: 170, side: 48, bottom: 56, minWidth: 460, minHeight: 140 };
async function loginClip(page, site) {
  let b = null;
  try {
    b = await page
      .locator(site.selectors.password)
      .first()
      .evaluate(
        (el, others) => {
          const rects = [];
          const add = (e) => {
            const r = e && e.getBoundingClientRect();
            if (r && r.width > 0 && r.height > 0) rects.push(r);
          };
          add(el.form || el.closest('form') || el.parentElement);
          for (const s of others) {
            try {
              add(document.querySelector(s));
            } catch {}
          }
          if (!rects.length) return null;
          return {
            x0: Math.min(...rects.map((r) => r.left)),
            y0: Math.min(...rects.map((r) => r.top)),
            x1: Math.max(...rects.map((r) => r.right)),
            y1: Math.max(...rects.map((r) => r.bottom)),
            vw: window.innerWidth,
            vh: window.innerHeight,
          };
        },
        [site.selectors.username, site.selectors.submit],
        { timeout: 1500 },
      );
  } catch {
    return null;
  }
  if (!b || b.x1 <= 0 || b.y1 <= 0 || b.x0 >= b.vw || b.y0 >= b.vh) return null;
  const w = Math.min(Math.max(b.x1 - b.x0 + 2 * CLIP.side, CLIP.minWidth), b.vw);
  const x = Math.min(Math.max(0, (b.x0 + b.x1) / 2 - w / 2), b.vw - w);
  const y = Math.max(0, b.y0 - CLIP.top);
  const height = Math.min(b.y1 + CLIP.bottom, b.vh) - y;
  if (height < CLIP.minHeight || w * height > 0.8 * b.vw * b.vh) return null;
  return { x: Math.round(x), y: Math.round(y), width: Math.round(w), height: Math.round(height) };
}

// Screenshot for the approval page. Only whoever approved sees it: /status requires their binding cookie. It is a JPEG
// in memory that never goes to disk, to the logs, to the API or to the errors, and it is dropped together with the
// request. The OCR checks the SAME image that is shown: if there is no OCR, if it fails or if the password (or the
// username, unless allowUsernameInPage) shows up, it isn't shown and the page says why.
async function captureForOwner(page, req, kind, secrets, site) {
  let shot;
  try {
    if (!ocrAvailable()) {
      shot = { omitted: 'ocr_unavailable' };
    } else {
      // The login one, cropped to the form; a failure one, whole (the message could be anywhere).
      const clip = kind === 'login' ? await loginClip(page, site) : null;
      let jpeg = await page.screenshot({ type: 'jpeg', quality: 70, animations: 'disabled', caret: 'hide', timeout: 10000, ...(clip ? { clip } : {}) });
      let text = null;
      try {
        text = await ocrPng(jpeg, { timeoutMs: 15000 });
      } catch {
        jpeg = null;
        shot = { omitted: 'ocr_failed' };
      }
      if (text !== null) {
        const findings = applyPolicy(scanOcr(text, secrets, 'screenshot'), site);
        shot = findings.length > 0 ? { omitted: 'secret_visible' } : { jpeg };
      }
    }
  } catch {
    shot = { omitted: 'capture_failed' };
  }
  req.shots[kind] = shot;
  req.events.emit('shot', kind);
}

async function inspectContext(context, secrets) {
  const findings = [];
  const cookies = await context.cookies();
  findings.push(...scanText(cookies.map((c) => `${c.name}=${c.value}`).join('\n'), secrets, 'cookies'));
  try {
    const state = await context.storageState({ indexedDB: true });
    findings.push(...scanText(JSON.stringify(state.origins || []), secrets, 'storage_all_origins'));
  } catch {
    findings.push({ where: 'storage_all_origins', secret: 'n/a', variant: 'unreadable' });
  }
  return findings;
}

function hostMatches(cookieDomain, host) {
  const d = String(cookieDomain || '').replace(/^\./, '').toLowerCase();
  return host === d || host.endsWith('.' + d);
}

// Only the registered cookies, each from its registered host (the site's or another allowed origin's).
function selectSessionCookies(cookies, site) {
  return cookies.filter((c) => site.sessionCookies.some((s) => s.name === c.name && hostMatches(c.domain, s.host)));
}

// Only the registered keys and only from the exact registered origin.
function selectSessionStorage(state, site) {
  const ls = site.sessionLocalStorage;
  if (!ls) return [];
  const o = (state.origins || []).find((x) => x.origin === ls.origin);
  const out = [];
  for (const k of ls.keys) {
    const it = o && (o.localStorage || []).find((e) => e.name === k);
    if (it && typeof it.value === 'string') out.push({ name: k, value: it.value });
  }
  return out;
}

async function runAction(page, site, actionName, origins, timeout) {
  const action = site.actions[actionName];
  if (!action) throw new DoormanError('action_not_registered');
  await gotoChecked(page, site.origin + action.path, origins, timeout);
  const out = {};
  for (const [k, sel] of Object.entries(action.extract)) {
    const t = await page.locator(sel).first().innerText({ timeout: 5000 }).catch(() => null);
    out[k] = t == null ? null : t.trim().slice(0, 2000);
  }
  return out;
}

// Failures that leave diagnostics (the page's structure, no values) and the ones that also leave a screenshot for
// the approval page.
const DIAG_CODES = ['login_timeout', 'site_timeout', 'navigation_failed', 'no_session_cookie', 'no_session_storage', 'input_mismatch'];
const FAIL_CAPTURE_CODES = [...DIAG_CODES, 'login_rejected', 'otp_rejected'];

function landingUrl(site, page) {
  if (site.landingPath) return site.origin + site.landingPath;
  const u = new URL(page.url());
  return u.origin + u.pathname;
}

export async function runLogin({ req, store, cfg, creds, guard = null }) {
  const site = req.site;
  const timeout = cfg.browser.stepTimeoutSeconds * 1000;
  // Wait for the sign-in's outcome (redirects, the app storing its session): longer than a single step.
  const outcomeTimeout = Math.min(Math.max(Number(cfg.browser.outcomeTimeoutSeconds) || 60, 10), 180) * 1000;
  const secrets = buildSecrets({ username: creds.username, password: creds.password, usernameKind: site.usernameKind });
  const unguard = guardSecrets(secrets);
  const browserSecrets = forBrowser(secrets);
  const origins = makeAllowedCheck(site);
  const tmpDir = path.join(cfg.dataDir, 'tmp');
  const blockedOrigins = new Set();
  const exfilFindings = [];
  const requestUrls = [];
  const navUrls = [];
  let browser = null;
  let context = null;
  let page = null;
  let unguardItems = () => {};
  try {
    store.setState(req, 'logging_in');
    // A site added from the phone: its addresses are checked again now, and the browser can only reach those.
    const pins = await addressPins(site, guard);
    browser = await launchDoormanChrome({ cfg, tmpDir, extraArgs: pinnedArgs(pins) });
    // If the owner rejects, it expires or the service shuts down: close the browser right away.
    const browserRef = browser;
    req.abort.signal.addEventListener('abort', () => browserRef.close().catch(() => {}), { once: true });
    if (req.abort.signal.aborted) throw new DoormanError('aborted');
    context = await restrictedContext(browser, origins, { blockedOrigins, requestUrls, exfilFindings, browserSecrets, locale: cfg.browser.locale });
    page = context.pages()[0] || (await context.newPage());
    page.on('framenavigated', (f) => {
      if (f === page.mainFrame()) navUrls.push(f.url());
    });

    // 1) The registered site's login page (and only from that origin).
    await gotoChecked(page, site.origin + site.loginPath, origins, timeout);
    await assertFormTarget(page, site.selectors.password, site.selectors.submit, origins, timeout);
    await settle(page, timeout);
    // What the approval page shows: the site as it loaded, before anything is typed.
    await captureForOwner(page, req, 'login', browserSecrets, site);
    // Again after loading: the page may have changed the form or navigated in the meantime.
    await assertFormTarget(page, site.selectors.password, site.selectors.submit, origins, timeout);
    await assertFormTarget(page, site.selectors.username, null, origins, timeout);
    // The username arrives validated and normalized from the approval page and is typed the way the site expects it
    // (e.g. the RUT with dots). Each field is read back; for the password only the length is compared (the value
    // never leaves the browser).
    // And once more right before typing: the names must still resolve only to public addresses.
    if (pins) await guard.resolve(site);
    const kind = usernameKindOf(site);
    const userField = page.locator(site.selectors.username).first();
    const passField = page.locator(site.selectors.password).first();
    const userOk = async () => kind.matches(await userField.inputValue({ timeout }), creds.username);
    const passOk = async () =>
      (await passField.evaluate((el) => (typeof el.value === 'string' ? el.value.length : -1), null, { timeout })) === creds.password.length;
    await enterChecked(userField, kind.toSite(creds.username, site) || creds.username, site.inputMode, userOk, 'username', req, timeout);
    await enterChecked(passField, creds.password, site.inputMode, passOk, 'password', req, timeout);
    // Both again right before submitting: a mask that runs when the field loses focus may have changed the username.
    await sleep(READBACK_SETTLE_MS);
    if (!(await userOk())) throw inputMismatch('username');
    if (!(await passOk())) throw inputMismatch('password');
    creds.username = null;
    creds.password = null;
    origins.assert(page.url());
    await clickAndSettle(page, site.selectors.submit, site.selectors.password, timeout);
    let outcome = await waitOutcome(page, site, origins, outcomeTimeout);

    // 2) Optional SMS step: the owner types the code on the approval page. In an automatic sign-in nobody approved
    //    from a phone: a link for the code is issued, which the agent sends to the owner.
    if (outcome === 'otp') {
      if (req.auto) store.issueLink(req);
      req.otpDeadline = Date.now() + cfg.approval.otpTimeoutSeconds * 1000;
      const otpPromise = new Promise((resolve, reject) => {
        req.otp = { resolve, reject };
      });
      store.setState(req, 'needs_otp');
      const otp = await otpPromise;
      req.otp = null;
      req.otpDeadline = null;
      secrets.push({ id: 'otp', value: otp, ocr: false, onlyLogs: true });
      store.setState(req, 'logging_in');
      await settle(page, timeout);
      await assertFormTarget(page, site.selectors.otp, site.selectors.otpSubmit, origins, timeout);
      await page.locator(site.selectors.otp).first().fill(otp, { timeout });
      await clickAndSettle(page, site.selectors.otpSubmit, site.selectors.otp, timeout);
      outcome = await waitOutcome(page, site, origins, outcomeTimeout);
      if (outcome === 'otp' || outcome === 'error') throw new DoormanError('otp_rejected');
    }
    if (outcome === 'error') throw new DoormanError('login_rejected');
    if (outcome !== 'success') throw new DoormanError('login_timeout');
    await page.waitForLoadState('load', { timeout }).catch(() => {});
    await sleep(300);

    // 3) Leak check inside the doorman's browser.
    store.setState(req, 'checking');
    const ocrMode = cfg.checks.screenshotOcr;
    const findings = [];
    findings.push(...(await inspectPage(page, browserSecrets, { ocrMode })));
    let landing = landingUrl(site, page);
    if (site.landingPath && originOf(page.url()) + new URL(page.url()).pathname !== landing) {
      await gotoChecked(page, landing, origins, timeout);
      await page.waitForLoadState('load', { timeout }).catch(() => {});
      await sleep(300);
      findings.push(...(await inspectPage(page, browserSecrets, { ocrMode })));
    }
    let actionOutput = null;
    if (req.mode === 'action') {
      actionOutput = await runAction(page, site, req.action, origins, timeout);
      findings.push(...scanText(JSON.stringify(actionOutput), secrets, 'action_output'));
      findings.push(...(await inspectPage(page, browserSecrets, { ocrMode })));
    }
    findings.push(...(await inspectContext(context, browserSecrets)));
    findings.push(...scanText(navUrls.join('\n'), browserSecrets, 'url_history'));
    findings.push(...scanText(requestUrls.join('\n'), browserSecrets, 'request_urls'));
    findings.push(...exfilFindings);
    let sessionCookies = null;
    let sessionItems = null;
    if (req.mode === 'cookies') {
      sessionCookies = selectSessionCookies(await context.cookies(), site);
      if (site.sessionCookies.length > 0 && sessionCookies.length === 0) throw new DoormanError('no_session_cookie');
      if (site.sessionLocalStorage) {
        sessionItems = selectSessionStorage(await context.storageState(), site);
        if (sessionItems.length !== site.sessionLocalStorage.keys.length) throw new DoormanError('no_session_storage');
        // Safety net: if a log line ever contained those values, the line is suppressed.
        unguardItems = guardSecrets(sessionItems.map((it, i) => ({ id: `session_${i}`, value: it.value, ocr: false })));
      }
    }

    // 4) Files: dataDir is scanned (including the live profile of the doorman's Chrome in tmp/) BEFORE the browser
    //    is closed, and again afterwards (leftovers and logs).
    if (cfg.browser.keepProfileForInspection) {
      // Development only: a copy of the profile so the tests can inspect it on their own.
      fs.cpSync(tmpDir, path.join(cfg.dataDir, 'inspection', req.id), {
        recursive: true,
        filter: (src) => {
          try {
            const st = fs.lstatSync(src);
            return st.isDirectory() || st.isFile();
          } catch {
            return false;
          }
        },
      });
    }
    const live = scanDir(cfg.dataDir, browserSecrets, { label: 'file' });
    findings.push(...live.findings);
    await context.close();
    context = null;
    await browser.close();
    browser = null;
    const files = scanDir(cfg.dataDir, browserSecrets, { label: 'file' });
    findings.push(...files.findings);
    files.files = Math.max(files.files, live.files);
    files.bytes = Math.max(files.bytes, live.bytes);
    files.images = [...new Set([...live.images, ...files.images])];
    const logsDir = path.join(cfg.dataDir, 'logs');
    if (fs.existsSync(logsDir)) findings.push(...scanDir(logsDir, secrets, { label: 'log' }).findings);
    for (const img of files.images) findings.push({ where: 'file', secret: 'n/a', variant: 'image_file', path: img });

    const effective = applyPolicy(findings, site);
    const seen = new Set();
    const summary = [];
    for (const f of effective) {
      const item = { where: f.where, secret: f.secret, variant: f.variant, path: f.path };
      const key = JSON.stringify(item);
      if (!seen.has(key)) {
        seen.add(key);
        summary.push(item);
      }
    }
    logger.info('leak_check', {
      request_id: req.id,
      site: site.id,
      clean: effective.length === 0,
      findings: summary,
      files_scanned: files.files,
      bytes_scanned: files.bytes,
      blocked_origins: [...blockedOrigins],
    });
    if (effective.length > 0) {
      store.setState(req, 'blocked', { error: { code: 'leak_detected', findings: summary } });
      return;
    }

    // 5) Delivery.
    store.mark(req, 'handoff');
    if (req.mode === 'action') {
      store.setState(req, 'completed', {
        result: { action: req.action, output: actionOutput, blocked_origins: [...blockedOrigins], files_scanned: files.files },
      });
      return;
    }
    if (!cfg.target.cdpUrl) throw new DoormanError('no_target_configured');
    const delivered = sessionCookies.length > 0 ? await injectCookies(cfg.target.cdpUrl, sessionCookies, site) : [];
    sessionCookies = null;
    if (site.sessionCookies.length > 0 && delivered.length === 0) throw new DoormanError('handoff_failed');
    let deliveredStorage = [];
    if (sessionItems && sessionItems.length > 0) {
      deliveredStorage = await injectLocalStorage(cfg.target.cdpUrl, site.sessionLocalStorage.origin, sessionItems);
      sessionItems = null;
      if (deliveredStorage.length !== site.sessionLocalStorage.keys.length) throw new DoormanError('handoff_failed');
    }
    if (delivered.length === 0 && deliveredStorage.length === 0) throw new DoormanError('handoff_failed');
    logger.info('handoff', { request_id: req.id, site: site.id, cookies: delivered, storage: deliveredStorage, target: new URL(cfg.target.cdpUrl).host });
    store.setState(req, 'delivered', {
      result: {
        delivered_cookies: delivered,
        delivered_storage: deliveredStorage,
        landing_url: landing,
        blocked_origins: [...blockedOrigins],
        files_scanned: files.files,
      },
    });
  } catch (err) {
    // If the request was already closed from outside (expired, rejected by the owner, shutdown) there is nothing left to do.
    if (!req.abort.signal.aborted) {
      const code = err instanceof DoormanError ? err.code : err && err.name === 'TimeoutError' ? 'site_timeout' : 'internal_error';
      if (code === 'internal_error') logger.error('runner_error', { request_id: req.id, err });
      // If the sign-in didn't finish, leave on the request where it stopped (no values) so the site entry can be
      // adjusted. If the site changed what was typed, the fields are cleared before diagnosing and capturing: nothing
      // was submitted.
      if (page && code === 'input_mismatch') {
        for (const sel of [site.selectors.username, site.selectors.password]) {
          await page.locator(sel).first().fill('', { timeout: 3000 }).catch(() => {});
        }
      }
      let diag = null;
      if (page && DIAG_CODES.includes(code)) {
        diag = await Promise.race([
          diagnose(page, site, { blockedOrigins, navUrls, browserSecrets }).catch(() => null),
          sleep(8000).then(() => null),
        ]);
      }
      // And for the approval page, the screen where it stopped (with the same filter as the login one).
      if (page && FAIL_CAPTURE_CODES.includes(code)) {
        await Promise.race([captureForOwner(page, req, 'failure', browserSecrets, site).catch(() => {}), sleep(8000)]);
      }
      const field = err instanceof DoormanError && err.field ? { field: err.field } : {};
      // A refused address says why and which host (no secrets: a reason code and a host name).
      const refusal = err instanceof DoormanError && code === 'site_address_refused' && err.extra ? { reason: err.extra.reason, host: err.extra.host } : {};
      store.setState(req, 'failed', { error: { code, ...field, ...refusal, ...(diag ? { diag } : {}) } });
    }
  } finally {
    creds.username = null;
    creds.password = null;
    if (context) await context.close().catch(() => {});
    if (browser) await browser.close().catch(() => {});
    unguard();
    unguardItems();
  }
}
