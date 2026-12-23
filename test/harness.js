// Test harness: starts the fake site, the lookalike site, a TARGET Chrome of its own (never the agent's one on
// 19222), the doorman as a child process (to capture stdout/stderr) and a "phone".
import { spawn } from 'node:child_process';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startFakeSite, startLookalike } from '../fake-site/server.js';
import { chromeExecutable, loadPlaywright } from '../src/pw.js';
import { sleep } from '../src/util.js';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FORBIDDEN_PORT = 19222; // the agent's real Chrome: never touched
// The agent's name on the test approval pages (agent.name).
export const AGENT_NAME = 'Test Agent';
const children = new Set();
process.on('exit', () => {
  for (const c of children) {
    try {
      c.kill('SIGKILL');
    } catch {}
  }
});

export function tmpRoot(label) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `doorman-${label}-`));
}

// ---- Canaries ---------------------------------------------------------------------------
const OCR_SAFE = 'ACEFHJKMNPRTUVWXY3479';
function core(n) {
  let s = '';
  for (let i = 0; i < n; i++) s += OCR_SAFE[crypto.randomInt(OCR_SAFE.length)];
  return s;
}
function rutDv(body) {
  let sum = 0;
  let m = 2;
  for (let i = body.length - 1; i >= 0; i--) {
    sum += Number(body[i]) * m;
    m = m === 7 ? 2 : m + 1;
  }
  const r = 11 - (sum % 11);
  return r === 11 ? '0' : r === 10 ? 'K' : String(r);
}
export function makeCanary() {
  const body = String(crypto.randomInt(10_000_000, 30_000_000));
  const pwCore = core(18);
  return {
    rut: `${body}-${rutDv(body)}`,
    rutBody: body,
    pwCore,
    // special characters (and one non-ASCII letter) to exercise URL/HTML/JSON/base64/latin1 encodings
    password: `Cn${pwCore}&=+% <"'#ñ`,
  };
}

// ---- INDEPENDENT detector (does not use src/leakscan.js) ---------------------------------
function lowerAscii(buf) {
  const out = Buffer.from(buf);
  for (let i = 0; i < out.length; i++) if (out[i] >= 65 && out[i] <= 90) out[i] += 32;
  return out;
}
function dotted(body) {
  return body.replace(/\B(?=(\d{3})+(?!\d))/g, '.');
}
export function independentFind(input, canary) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
  if (buf.length === 0) return [];
  const hits = new Set();
  const needles = [
    ['password', Buffer.from(canary.pwCore.toLowerCase())],
    ['password', Buffer.from(canary.pwCore.toLowerCase(), 'utf16le')],
    ['rut', Buffer.from(canary.rutBody)],
    ['rut', Buffer.from(dotted(canary.rutBody))],
    ['rut', Buffer.from(canary.rutBody, 'utf16le')],
  ];
  const check = (b, how) => {
    const low = lowerAscii(b);
    for (const [who, n] of needles) if (low.indexOf(n) !== -1) hits.add(`${who}:${how}`);
  };
  check(buf, 'raw');
  const latin = buf.toString('latin1');
  if (latin.includes('%')) {
    try {
      check(Buffer.from(latin.replace(/%([0-9a-fA-F]{2})/g, (_, x) => String.fromCharCode(parseInt(x, 16))), 'latin1'), 'urldecoded');
    } catch {}
  }
  for (const m of latin.matchAll(/[A-Za-z0-9+/_-]{16,}={0,2}/g)) {
    const tok = m[0];
    for (let off = 0; off < 4; off++) {
      const t = tok.slice(off);
      check(Buffer.from(t.replace(/-/g, '+').replace(/_/g, '/'), 'base64'), 'base64');
    }
  }
  return [...hits];
}

export function scanDirIndependent(dir, canary, { exclude = [] } = {}) {
  const findings = [];
  const images = [];
  let files = 0;
  const walk = (d) => {
    let entries = [];
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (exclude.some((x) => p.startsWith(x))) continue;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) {
        files += 1;
        if (/\.(png|jpe?g|webp|gif|bmp|tiff?)$/i.test(e.name)) images.push(path.relative(dir, p));
        let data;
        try {
          data = fs.readFileSync(p);
        } catch {
          continue;
        }
        for (const h of independentFind(data, canary)) findings.push(`${path.relative(dir, p)} → ${h}`);
      }
    }
  };
  walk(dir);
  return { findings, images, files };
}

// ---- Target Chrome (stands in for the agent's Chrome, on ANOTHER port and profile) -------
export async function startTargetChrome(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const exe = chromeExecutable();
  const args = [
    '--headless=new',
    '--remote-debugging-port=0',
    '--remote-debugging-address=127.0.0.1',
    `--user-data-dir=${dir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--use-mock-keychain',
    '--password-store=basic',
    '--disable-sync',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-breakpad',
    '--disable-crash-reporter',
    'about:blank',
  ];
  const child = spawn(exe, args, { stdio: ['ignore', 'pipe', 'pipe'], env: { HOME: os.homedir(), PATH: '/usr/bin:/bin' } });
  children.add(child);
  const out = [];
  child.stdout.on('data', (d) => out.push(d));
  child.stderr.on('data', (d) => out.push(d));
  let port = null;
  for (let i = 0; i < 150 && !port; i++) {
    try {
      const first = fs.readFileSync(path.join(dir, 'DevToolsActivePort'), 'utf8').split('\n')[0];
      if (/^\d+$/.test(first)) port = Number(first);
    } catch {}
    if (!port) await sleep(100);
  }
  if (!port) throw new Error('the target Chrome did not start');
  if (port === FORBIDDEN_PORT) {
    child.kill('SIGKILL');
    throw new Error('forbidden port');
  }
  return {
    port,
    cdpUrl: `http://127.0.0.1:${port}`,
    dir,
    output: () => Buffer.concat(out),
    async stop() {
      if (child.exitCode !== null) return;
      child.kill('SIGTERM');
      await Promise.race([new Promise((r) => child.once('exit', r)), sleep(5000)]);
      if (child.exitCode === null) child.kill('SIGKILL');
      children.delete(child);
    },
  };
}

// ---- Doorman config and process ----------------------------------------------------------
const SELECTORS = {
  username: '#rut',
  password: '#password',
  submit: '#sign-in',
  success: '#welcome',
  error: '#error',
  otp: '#code',
  otpSubmit: '#verify',
};
export const LEAK_VARIANTS = ['dom', 'url', 'localstorage', 'sessionstorage', 'cookie', 'canvas'];

export function brokerConfig({ dataDir, fake, target, keepProfile = false, ttlSeconds = 120, remember = null, preview = true }) {
  const base = {
    origin: fake.origin,
    selectors: SELECTORS,
    sessionCookies: ['fb_session'],
    usernameKind: 'rut',
    landingPath: '/account',
  };
  return {
    dataDir,
    api: { host: '127.0.0.1', port: 0 },
    approval: { host: '127.0.0.1', port: 0, ttlSeconds, otpTimeoutSeconds: 60, waitForStepSeconds: 20, preview },
    agent: { name: AGENT_NAME },
    ...(remember ? { remember } : {}),
    target: { cdpUrl: target.cdpUrl, denyPorts: [FORBIDDEN_PORT] },
    browser: { keepProfileForInspection: keepProfile, stepTimeoutSeconds: 15, outcomeTimeoutSeconds: 15 },
    checks: { screenshotOcr: 'required' },
    limits: { maxActiveRequests: 3 },
    sites: [
      {
        ...base,
        id: 'fake-bank',
        name: 'Fake Bank (test)',
        loginPath: '/login',
        actions: { 'last-transaction': { path: '/transactions', extract: { transaction: '#last-transaction', balance: '#balance' } } },
      },
      { ...base, id: 'bank-redirects', name: 'Bank that redirects to a lookalike', loginPath: '/login-redirect' },
      // For "Remember on this Mac": another identical site (each site remembers its own) and an excluded one.
      { ...base, id: 'bank-two', name: 'Bank Two (test)', loginPath: '/login' },
      { ...base, id: 'bank-no-remember', name: 'Bank that is never remembered', loginPath: '/login', remember: false },
      // Session in localStorage (SPA with a token): no cookie; "signed in" = the key shows up.
      {
        ...base,
        id: 'bank-spa',
        name: 'SPA bank (session in localStorage)',
        loginPath: '/login?variant=spa',
        landingPath: '/app',
        selectors: { ...SELECTORS, success: undefined },
        sessionCookies: [],
        sessionLocalStorage: { keys: ['fb_token'] },
      },
      { ...base, id: 'bank-external-action', name: 'Bank whose form posts to another origin', loginPath: '/login-external-action' },
      { ...base, id: 'bank-exfil', name: 'Bank with an exfiltrating script', loginPath: '/login-exfil' },
      // Like some Auth0 pages: the button only works once window.onload has fired.
      { ...base, id: 'bank-slow-load', name: 'Bank that enables the button once loaded', loginPath: '/login-slow-load' },
      // Sign-in through Auth0: the session is a cookie of ANOTHER host (the test "Auth0" on localhost) and the app
      // stores nothing of its own; "signed in" = reaching /go/.
      {
        ...base,
        id: 'bank-sso',
        name: 'Bank that signs in on another host (like Auth0)',
        loginPath: '/login-sso',
        landingPath: '/go/home',
        allowedOrigins: [fake.ssoOrigin],
        successPath: '/go/',
        selectors: { ...SELECTORS, success: undefined },
        sessionCookies: [{ origin: fake.ssoOrigin, name: 'sso_session' }],
      },
      // RUT: the strict site only accepts 12.345.678-5 (and has no formatter of its own). With rutFormat "dots"
      // the doorman writes it that way even when it is typed without a format; "plain" is the negative control.
      { ...base, id: 'bank-strict', name: 'Bank that requires the RUT with dots', loginPath: '/login-strict', rutFormat: 'dots' },
      { ...base, id: 'bank-strict-plain', name: 'Strict bank with a plain RUT (control)', loginPath: '/login-strict', rutFormat: 'plain' },
      // Reading the fields back: a mask that only understands keystrokes (fixed by typing) and fields that cut what
      // is typed (input_mismatch, nothing is submitted).
      { ...base, id: 'bank-mask', name: 'Bank with a keystroke mask', loginPath: '/login-mask' },
      { ...base, id: 'bank-short-rut', name: 'Bank that cuts the RUT', loginPath: '/login-short-rut' },
      { ...base, id: 'bank-short-password', name: 'Bank that cuts the password', loginPath: '/login-short-password' },
      // Another username kind (email): only for the approval page.
      { ...base, id: 'fake-email', name: 'Email service (test)', loginPath: '/login', usernameKind: 'email' },
      ...LEAK_VARIANTS.map((v) => ({ ...base, id: `leak-${v}`, name: `Bank with a ${v} leak`, loginPath: `/login?variant=${v}` })),
    ],
  };
}

export async function startBroker({ dir, config, token, extraEnv = {} }) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const cfgPath = path.join(dir, 'config.json');
  fs.writeFileSync(cfgPath, JSON.stringify(config, null, 2), { mode: 0o600 });
  const child = spawn(process.execPath, [path.join(ROOT, 'src', 'server.js')], {
    // DOORMAN_CHROME runs the whole suite with another Chrome (for example, the production copy in
    // /opt/doorman/runtime): the doorman, the target Chrome and the "phone" all use it.
    env: {
      PATH: process.env.PATH,
      HOME: os.homedir(),
      DOORMAN_CONFIG: cfgPath,
      DOORMAN_AGENT_TOKEN: token,
      ...(process.env.DOORMAN_CHROME ? { DOORMAN_CHROME: process.env.DOORMAN_CHROME } : {}),
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  children.add(child);
  const stdout = [];
  const stderr = [];
  child.stdout.on('data', (d) => stdout.push(d));
  child.stderr.on('data', (d) => stderr.push(d));
  let info = null;
  for (let i = 0; i < 200 && !info; i++) {
    for (const line of Buffer.concat(stdout).toString('utf8').split('\n')) {
      try {
        const j = JSON.parse(line);
        if (j.event === 'listening') info = j;
      } catch {}
    }
    if (!info) {
      if (child.exitCode !== null) throw new Error('the doorman exited during startup');
      await sleep(50);
    }
  }
  if (!info) throw new Error('the doorman did not start');
  return {
    api: info.api,
    approval: info.approval_public,
    dataDir: config.dataDir,
    stdout: () => Buffer.concat(stdout),
    stderr: () => Buffer.concat(stderr),
    logLines: () =>
      Buffer.concat(stdout)
        .toString('utf8')
        .split('\n')
        .filter(Boolean)
        .map((l) => {
          try {
            return JSON.parse(l);
          } catch {
            return { raw: true };
          }
        }),
    async stop() {
      if (child.exitCode !== null) return;
      child.kill('SIGTERM');
      await Promise.race([new Promise((r) => child.once('exit', r)), sleep(8000)]);
      if (child.exitCode === null) child.kill('SIGKILL');
      children.delete(child);
    },
  };
}

export function apiClient(broker, token) {
  return async (method, p, body, headers = {}) => {
    const r = await fetch(broker.api + p, {
      method,
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null;
    try {
      json = await r.json();
    } catch {}
    return { status: r.status, json };
  };
}

export async function waitTerminal(api, id, timeoutMs = 90000) {
  const terminal = new Set(['delivered', 'completed', 'failed', 'blocked', 'expired', 'rejected', 'cancelled']);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const r = await api('GET', `/v1/requests/${id}`);
    if (r.json && terminal.has(r.json.state)) return r.json;
    await sleep(200);
  }
  throw new Error('the request did not finish in time');
}

// ---- HTTP "phone" (for precise negative tests) ---------------------------------------------
export function httpPhone(approvalUrl) {
  const u = new URL(approvalUrl);
  const jar = new Map();
  const bodies = [];
  async function request(method, p, form, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (jar.size) headers.cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    let body;
    if (form) {
      body = new URLSearchParams(form).toString();
      headers['content-type'] ??= 'application/x-www-form-urlencoded';
      headers.origin ??= u.origin;
      headers['sec-fetch-site'] ??= 'same-origin';
      for (const [k, v] of Object.entries(headers)) if (v === null) delete headers[k];
    }
    const r = await fetch(new URL(p, u), { method, headers, body, redirect: 'manual' });
    for (const sc of r.headers.getSetCookie()) {
      const kv = sc.split(';')[0];
      const i = kv.indexOf('=');
      jar.set(kv.slice(0, i), kv.slice(i + 1));
    }
    const text = await r.text();
    bodies.push(text);
    return { status: r.status, headers: r.headers, text, setCookie: r.headers.getSetCookie() };
  }
  const csrfOf = (html) => (/name="csrf" value="([^"]+)"/.exec(html) || [])[1];
  return {
    jar,
    bodies,
    request,
    csrfOf,
    path: u.pathname,
    async open() {
      return request('GET', u.pathname);
    },
    // Full flow: open, submit the credentials (with "Remember" if asked, and any extra field such as the new-site
    // confirmation), (SMS code), wait for the final result.
    async approve({ username, password, getSms, remember = false, extra = {} }) {
      const g = await request('GET', u.pathname);
      if (g.status !== 200) return { final: g };
      const p = await request('POST', u.pathname, { csrf: csrfOf(g.text), username, password, ...(remember ? { remember: '1' } : {}), ...extra });
      if (p.status !== 303) return { final: p, post: p };
      // /status answers in ~2.5 s at most (a progress page that reloads itself): keep asking until the final
      // result, with a time limit instead of a number of rounds.
      const deadline = Date.now() + 120000;
      while (Date.now() < deadline) {
        const s = await request('GET', `${u.pathname}/status`);
        if (/id="otp"/.test(s.text)) {
          let code = null;
          for (let k = 0; k < 50 && !code; k++) {
            code = getSms ? getSms() : null;
            if (!code) await sleep(100);
          }
          const o = await request('POST', `${u.pathname}/code`, { csrf: csrfOf(s.text), otp: code || '000000' });
          if (o.status !== 303) return { final: o, post: p };
          continue;
        }
        if (!/http-equiv="refresh"/.test(s.text)) return { final: s, post: p };
      }
      throw new Error('the phone never got a final answer');
    },
  };
}

// ---- "Phone" with a real browser (a separate headless Chrome, throwaway profile) ----------
export async function launchPhoneBrowser() {
  const { chromium } = loadPlaywright();
  return chromium.launch({ executablePath: chromeExecutable(), headless: true });
}

export async function browserPhoneApprove(browser, approvalUrl, { username, password, getSms, onOtpPage }) {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const responses = [];
  const approvalOrigin = new URL(approvalUrl).origin;
  page.on('response', async (r) => {
    if (r.url().startsWith(approvalOrigin)) {
      try {
        responses.push(await r.text());
      } catch {}
    }
  });
  const nextDoc = () => page.waitForEvent('framenavigated', { predicate: (f) => f === page.mainFrame(), timeout: 90000 });
  try {
    await page.goto(approvalUrl);
    const attrs = await page.evaluate(() => ({
      username: document.querySelector('#username')?.getAttribute('autocomplete'),
      password: document.querySelector('#password')?.getAttribute('autocomplete'),
      passwordType: document.querySelector('#password')?.getAttribute('type'),
    }));
    await page.fill('#username', username);
    await page.fill('#password', password);
    await Promise.all([nextDoc(), page.click('#approve')]);
    let otpAttrs = null;
    let finalText = null;
    const deadline = Date.now() + 120000;
    while (Date.now() < deadline) {
      await page.waitForLoadState('domcontentloaded').catch(() => {});
      if (await page.locator('#otp').isVisible().catch(() => false)) {
        otpAttrs = await page.evaluate(() => ({
          autocomplete: document.querySelector('#otp')?.getAttribute('autocomplete'),
          inputmode: document.querySelector('#otp')?.getAttribute('inputmode'),
        }));
        if (onOtpPage) await onOtpPage();
        let code = null;
        for (let k = 0; k < 50 && !code; k++) {
          code = getSms();
          if (!code) await sleep(100);
        }
        await page.fill('#otp', code || '000000');
        await Promise.all([nextDoc(), page.click('#send-code')]);
        continue;
      }
      const fin = await page.locator('.result-title').first().textContent({ timeout: 500 }).catch(() => null);
      if (fin) {
        finalText = fin.trim();
        break;
      }
      await nextDoc().catch(() => {}); // waiting page: it reloads itself
    }
    await sleep(200);
    return { attrs, otpAttrs, finalText, responses };
  } finally {
    await ctx.close();
  }
}

// ---- Inspecting the target Chrome (what the agent would see) -------------------------------
export async function inspectTarget(cdpUrl, url) {
  const { chromium } = loadPlaywright();
  const browser = await chromium.connectOverCDP(cdpUrl);
  try {
    const ctx = browser.contexts()[0];
    const page = await ctx.newPage();
    await page.goto(url, { waitUntil: 'load' });
    await sleep(300);
    const dom = await page.evaluate(() => ({
      html: document.documentElement.outerHTML,
      text: document.body ? document.body.innerText : '',
      values: [...document.querySelectorAll('input,textarea')].map((e) => e.value),
      ls: Object.entries(localStorage),
      ss: Object.entries(sessionStorage),
      name: window.name,
      title: document.title,
    }));
    const cookies = await ctx.cookies();
    const history = await page.evaluate(() => history.length);
    const finalUrl = page.url();
    const png = await page.screenshot({ fullPage: true, type: 'png' });
    const urls = ctx.pages().map((p) => p.url());
    await page.close();
    return { dom, cookies, finalUrl, urls, png, history };
  } finally {
    await browser.close().catch(() => {});
  }
}

export async function evaluateInTarget(cdpUrl, html) {
  // Positive-control page: shows a text to check that the OCR does detect it.
  const { chromium } = loadPlaywright();
  const browser = await chromium.connectOverCDP(cdpUrl);
  try {
    const page = await browser.contexts()[0].newPage();
    await page.setContent(html);
    const png = await page.screenshot({ type: 'png' });
    await page.close();
    return png;
  } finally {
    await browser.close().catch(() => {});
  }
}

// Raw HTTP request (fetch can't change the Host header).
export function rawRequest(url, { method = 'GET', headers = {}, body } = {}) {
  const u = new URL(url);
  return new Promise((resolve, reject) => {
    const r = http.request(
      { host: u.hostname, port: u.port, path: u.pathname + u.search, method, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}

export function rm(p) {
  try {
    fs.rmSync(p, { recursive: true, force: true });
  } catch {}
}

export { startFakeSite, startLookalike };
