// Unit tests for the leak detector, the logger, config validation, the RUT and field helpers, the vault and the UI strings.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { scanText, scanBuffer, scanOcr, buildSecrets, rutForms, scanDir } from '../src/leakscan.js';
import { normalizeRut, formatRut, rutCheckDigit } from '../src/rut.js';
import { usernameKindOf, USERNAME_KINDS } from '../src/fields.js';
import { LOCALES, DEFAULT_LOCALE, messagesFor } from '../src/i18n.js';
import { guardSecrets, log, configureLog } from '../src/log.js';
import { validateSite, loadConfig } from '../src/config.js';
import { toCdpCookie } from '../src/cdp.js';
import { Vault, finishRemember } from '../src/remember.js';
import { makeCanary, tmpRoot, rm } from './harness.js';

const canary = makeCanary();
const secrets = buildSecrets({ username: canary.rut, password: canary.password, usernameKind: 'rut' });
const found = (text, where = 't') => scanText(text, secrets, where).map((f) => `${f.secret}:${f.variant}`);
const randomNoise = (n) => crypto.randomBytes(n).toString('base64');

test('detects the password in its usual encodings', () => {
  const pw = canary.password;
  const cases = {
    raw: `xx ${pw} yy`,
    uppercase: pw.toUpperCase(),
    url: `/account?ref=${encodeURIComponent(pw)}`,
    url_double: encodeURIComponent(encodeURIComponent(pw)),
    form: new URLSearchParams({ password: pw }).toString(),
    html: pw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'),
    json: JSON.stringify({ p: pw }),
    hex: Buffer.from(pw).toString('hex'),
  };
  for (const [name, text] of Object.entries(cases)) {
    assert.ok(found(text).some((f) => f.startsWith('password:')), `missed variant ${name}`);
  }
});

test('detects the password even when the browser normalizes it (URL with %27, serialized HTML)', () => {
  const pw = canary.password;
  const viaUrlParser = new URL('http://x/account?ref=' + encodeURIComponent(pw)).href; // ' → %27
  assert.ok(!viaUrlParser.includes(encodeURIComponent(pw)), 'the URL parser changes the encoding');
  assert.ok(found(viaUrlParser).some((f) => f.startsWith('password:')), 'missed the password in a normalized URL');
  const outerHtmlStyle = `<div hidden>${pw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')}</div>`;
  assert.ok(found(outerHtmlStyle).some((f) => f.startsWith('password:')), 'missed the password in serialized HTML');
  const numericEntities = [...pw].map((c) => `&#${c.codePointAt(0)};`).join('');
  assert.ok(found(numericEntities).some((f) => f.startsWith('password:')), 'missed numeric entities');
  // Go/ensure_ascii style: quotes as \" and < > & ' and non-ASCII as \uXXXX
  const jsonUnicode = [...pw]
    .map((c) => (c === '"' ? '\\"' : c === '\\' ? '\\\\' : /[^\x20-\x7e]|['&<>]/.test(c) ? '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0') : c))
    .join('');
  assert.ok(found(jsonUnicode).some((f) => f.startsWith('password:')), 'missed JSON with \\uXXXX');
});

test('detects embedded base64 at any alignment (utf8 and latin1)', () => {
  for (const enc of ['utf8', 'latin1']) {
    for (let k = 0; k < 3; k++) {
      const blob = Buffer.concat([crypto.randomBytes(5 + k), Buffer.from(canary.password, enc), crypto.randomBytes(7)]).toString('base64');
      assert.ok(found(blob).includes('password:base64'), `base64 ${enc} alignment ${k}`);
      const url = blob.replace(/\+/g, '-').replace(/\//g, '_');
      assert.ok(found(url).some((f) => f.startsWith('password:base64')), `base64url ${enc} alignment ${k}`);
    }
  }
});

test('detects the RUT with and without dots', () => {
  const forms = rutForms(canary.rut);
  assert.equal(forms.length, 3);
  for (const f of forms) assert.ok(found(`RUT: ${f}`).some((x) => x.startsWith('username:')), 'RUT form not detected');
});

test('no false positives in random text', () => {
  for (let i = 0; i < 50; i++) assert.deepEqual(found(randomNoise(4000) + ' 12.345.678-5 hello world'), []);
});

test('detects in UTF-16LE and latin1 binary buffers', () => {
  const b1 = Buffer.concat([crypto.randomBytes(100), Buffer.from(canary.password, 'utf16le'), crypto.randomBytes(100)]);
  const b2 = Buffer.concat([crypto.randomBytes(100), Buffer.from(canary.password, 'latin1'), crypto.randomBytes(100)]);
  assert.ok(scanBuffer(b1, secrets, 'f').some((f) => f.secret === 'password'));
  assert.ok(scanBuffer(b2, secrets, 'f').some((f) => f.secret === 'password'));
  assert.deepEqual(scanBuffer(crypto.randomBytes(200000), secrets, 'f'), []);
});

test('scanDir walks subdirectories, reports the path and detects images', () => {
  const dir = tmpRoot('unit-dir');
  try {
    fs.mkdirSync(path.join(dir, 'a', 'b'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'a', 'b', 'x.bin'), Buffer.concat([crypto.randomBytes(50), Buffer.from(canary.password), crypto.randomBytes(50)]));
    fs.writeFileSync(path.join(dir, 'a', 'clean.txt'), 'nothing');
    fs.writeFileSync(path.join(dir, 'screenshot.png'), crypto.randomBytes(10));
    const r = scanDir(dir, secrets);
    assert.equal(r.files, 3);
    assert.deepEqual(r.findings.map((f) => f.path), [path.join('a', 'b', 'x.bin')]);
    assert.deepEqual(r.images, ['screenshot.png']);
  } finally {
    rm(dir);
  }
});

test('OCR: tolerates typical confusions (O/0, I/1, S/5, B/8, Z/2, G/6)', () => {
  const ocrLike = `Balance $1.234.567\nCn${canary.pwCore} &=+8 <"'#\nend`;
  assert.ok(scanOcr(ocrLike, secrets).some((f) => f.secret === 'password'));
  const tricky = [{ id: 'password', value: 'QOSIBZGL7x9Rw2!', ocr: true }];
  assert.ok(scanOcr('Password: 0O5l8261 7x9Rw2', tricky).length === 1, 'did not tolerate OCR confusions');
  assert.deepEqual(scanOcr('Hello, Test Holder\nAvailable balance: $1.234.567', secrets), []);
});

test('the logger never writes an active secret (it replaces the line with a notice)', () => {
  const dir = tmpRoot('unit-log');
  const file = path.join(dir, 'l.log');
  const original = process.stdout.write.bind(process.stdout);
  const captured = [];
  process.stdout.write = (chunk, ...rest) => {
    captured.push(String(chunk));
    return true;
  };
  try {
    configureLog({ file });
    const unguard = guardSecrets(secrets);
    log('info', 'test', { data: `something ${canary.password} something` });
    log('info', 'test2', { data: Buffer.from(canary.password).toString('base64') });
    log('info', 'test3', { data: encodeURIComponent(canary.rut) });
    log('info', 'normal', { data: 'no secrets' });
    unguard();
  } finally {
    process.stdout.write = original;
    configureLog({ file: null });
  }
  const all = captured.join('') + fs.readFileSync(file, 'utf8');
  rm(dir);
  assert.equal((all.match(/log_suppressed/g) || []).length, 6, '3 lines must be suppressed (stdout + file)');
  assert.ok(all.includes('no secrets'));
  assert.ok(!all.includes(canary.pwCore) && !all.includes(canary.rutBody), 'the canary reached the log');
});

test('config: rejects insecure origins, paths, public binds and the agent’s port', () => {
  const ok = {
    id: 'site',
    origin: 'https://www.example.com',
    selectors: { username: '#u', password: '#p', submit: '#s', success: '#ok' },
    sessionCookies: ['sid'],
  };
  assert.doesNotThrow(() => validateSite(ok));
  assert.throws(() => validateSite({ ...ok, origin: 'http://www.example.com' }), /https only/);
  assert.throws(() => validateSite({ ...ok, origin: 'https://www.example.com/login' }), /exact origin/);
  assert.throws(() => validateSite({ ...ok, id: 'https://evil.example' }), /invalid id/);
  assert.throws(() => validateSite({ ...ok, sessionCookies: [] }), /sessionCookies/);
  const dir = tmpRoot('unit-cfg');
  try {
    const write = (obj) => {
      const f = path.join(dir, `c${crypto.randomInt(1e9)}.json`);
      fs.writeFileSync(f, JSON.stringify(obj));
      return f;
    };
    assert.throws(() => loadConfig(write({ api: { host: '0.0.0.0' } })), /loopback/);
    assert.throws(() => loadConfig(write({ approval: { host: '192.168.1.5' } })), /loopback/);
    assert.throws(() => loadConfig(write({ target: { cdpUrl: 'http://127.0.0.1:19222', denyPorts: [19222] } })), /forbidden/);
    assert.throws(() => loadConfig(write({ target: { cdpUrl: 'http://10.0.0.2:9222' } })), /127\.0\.0\.1/);
  } finally {
    rm(dir);
  }
});

test('example production config: refuses to start with placeholders; filled in, it validates', () => {
  const example = path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'config', 'doorman.production.example.json');
  assert.throws(() => loadConfig(example), /placeholders/);
  const dir = tmpRoot('unit-prod');
  try {
    const filled = fs
      .readFileSync(example, 'utf8')
      .replace(/<machine>\.<tailnet>/g, 'test-host.tail0000.ts.net')
      .replace(/<your-login>@<domain>/g, 'owner@example.com')
      .replace('"/var/doorman/data"', JSON.stringify(path.join(dir, 'data')))
      .replace('"/opt/doorman/agent-token"', JSON.stringify(path.join(dir, 'token')));
    const f = path.join(dir, 'config.json');
    fs.writeFileSync(f, filled);
    const cfg = loadConfig(f);
    assert.equal(cfg.approval.secureCookies, true);
    assert.equal(cfg.sites.size, 1);
    assert.equal(cfg.agent.name, 'Assistant');
    assert.equal(cfg.remember.enabled, false);
    assert.equal(cfg.browser.locale, 'en-US');
  } finally {
    rm(dir);
  }
});

// Sign-in through Auth0: the session is the Auth0 cookie, on another host of the site. It is registered with its
// origin (which must be in allowedOrigins), and "signed in" can mean reaching a path (successPath).
test('config: cookies from another allowed origin, and successPath', () => {
  const base = {
    id: 'sso',
    origin: 'https://app.example.com',
    allowedOrigins: ['https://login.example.com'],
    loginPath: '/login',
    selectors: { username: '#u', password: '#p', submit: '#s' },
  };
  const ok = validateSite({ ...base, successPath: '/go/', sessionCookies: ['sid', { origin: 'https://login.example.com', name: 'auth0' }] });
  assert.deepEqual(ok.sessionCookies.map((c) => `${c.name}@${c.host}`), ['sid@app.example.com', 'auth0@login.example.com']);
  assert.equal(ok.selectors.success, null, 'with successPath the success selector is optional');
  const cookie = (c) => validateSite({ ...base, successPath: '/go/', sessionCookies: [c] });
  assert.throws(() => cookie({ origin: 'https://other.example.com', name: 'auth0' }), /allowedOrigins/);
  assert.throws(() => cookie({ origin: 'https://login.example.com', name: 'with space' }), /invalid cookie name/);
  assert.throws(() => cookie({ name: 'auth0' }), /invalid origin/);
  assert.throws(() => validateSite({ ...base, successPath: '/', sessionCookies: ['sid'] }), /successPath/);
  assert.throws(() => validateSite({ ...base, successPath: '/log', sessionCookies: ['sid'] }), /login/);
  assert.throws(() => validateSite({ ...base, successPath: 'go/', sessionCookies: ['sid'] }), /must start with "\/"/);
  assert.throws(() => validateSite({ ...base, sessionCookies: ['sid'] }), /success/, 'without successPath or storage it still requires a selector');
});

test('toCdpCookie: a cookie from another allowed origin goes with that origin’s scheme and port', () => {
  const site = { origin: 'http://127.0.0.1:8080', allowedOrigins: ['http://127.0.0.1:8080', 'http://localhost:9090', 'https://login.example.com'] };
  const sso = toCdpCookie({ name: 's', value: 'v', domain: 'localhost', path: '/', httpOnly: true, sameSite: 'Lax' }, site);
  assert.equal(sso.url, 'http://localhost:9090/');
  assert.equal(sso.sourcePort, 9090);
  assert.equal(sso.sourceScheme, 'NonSecure');
  const auth0 = toCdpCookie({ name: 'auth0', value: 'v', domain: 'login.example.com', path: '/', secure: true, httpOnly: true, sameSite: 'None' }, site);
  assert.equal(auth0.url, 'https://login.example.com/');
  assert.equal(auth0.sourceScheme, 'Secure');
  assert.equal(auth0.sourcePort, 443);
  assert.equal(toCdpCookie({ name: 'sid', value: 'v', domain: '127.0.0.1', path: '/' }, site).url, 'http://127.0.0.1:8080/');
});

// By hand the RUT is typed without a format, and the password manager fills it in with dots and hyphen: the doorman
// accepts both, checks the check digit and writes it in the site's format (which the leak detector also recognizes).
test('RUT: normalizes any format, checks the digit and writes it the way the site wants', () => {
  assert.equal(rutCheckDigit('12345678'), '5');
  assert.equal(rutCheckDigit('10000013'), 'K');
  assert.equal(rutCheckDigit('10000004'), '0');
  for (const v of ['12.345.678-5', '123456785', '12345678-5', ' 12 345 678 - 5 ', '012.345.678-5']) {
    assert.equal(normalizeRut(v), '123456785', `should accept ${JSON.stringify(v)}`);
  }
  assert.equal(normalizeRut('10.000.013-k'), '10000013K', 'lowercase k');
  assert.equal(normalizeRut('1234567-4'), '12345674', '7-digit body');
  for (const v of ['12345678-4', '12.345.678-K', '12-345678-5', '123456-0', '123456789-0', 'abc', '', '12.345.678-55', '12345678 5x', null, 123456785]) {
    assert.equal(normalizeRut(v), null, `should reject ${JSON.stringify(v)}`);
  }
  assert.equal(formatRut('123456785', 'dots'), '12.345.678-5');
  assert.equal(formatRut('12.345.678-5', 'hyphen'), '12345678-5');
  assert.equal(formatRut('12345678-5', 'plain'), '123456785');
  assert.equal(formatRut('12345674', 'dots'), '1.234.567-4');
  assert.equal(formatRut('10000013k'), '10.000.013-K', 'dots by default');
  assert.equal(formatRut('12345678-4', 'dots'), null);
  assert.throws(() => formatRut('123456785', 'other'), /RUT format/);
  // Aligned with the detector: every format the doorman writes is one of those rutForms looks for.
  for (const v of ['123456785', '12345674', '10000013K']) {
    for (const f of ['dots', 'hyphen', 'plain']) assert.ok(rutForms(v).includes(formatRut(v, f)), `${f} of ${v} is not in rutForms`);
  }
});

test('config: per-site rutFormat (dots by default, only with usernameKind rut)', () => {
  const base = {
    id: 'rut',
    origin: 'https://www.example.com',
    selectors: { username: '#u', password: '#p', submit: '#s', success: '#ok' },
    sessionCookies: ['sid'],
  };
  assert.equal(validateSite({ ...base, usernameKind: 'rut' }).rutFormat, 'dots');
  assert.equal(validateSite({ ...base, usernameKind: 'rut', rutFormat: 'plain' }).rutFormat, 'plain');
  assert.equal(validateSite(base).rutFormat, null);
  assert.throws(() => validateSite({ ...base, usernameKind: 'rut', rutFormat: 'with-dots' }), /rutFormat/);
  assert.throws(() => validateSite({ ...base, rutFormat: 'dots' }), /usernameKind/);
});

// Each username kind validates and normalizes what is typed on the approval page, and when the site's field is read
// back it accepts a change of format but not a value that was cut or is different.
test('fields: normalization per username kind and read-back', () => {
  const rut = usernameKindOf({ usernameKind: 'rut' });
  assert.equal(rut.normalize('12.345.678-5'), '123456785');
  assert.equal(rut.normalize('12.345.678-4'), null);
  assert.equal(rut.toSite('123456785', { rutFormat: 'dots' }), '12.345.678-5');
  assert.equal(rut.toSite('123456785', { rutFormat: 'plain' }), '123456785');
  for (const ok of ['12.345.678-5', '12345678-5', '123456785', ' 12.345.678-5 ']) assert.ok(rut.matches(ok, '123456785'), ok);
  for (const bad of ['12.345.67', '12.345.678', '12..345.678-5', '12.345.678-6', '5', '', '1.2.3.4.5.6.7.8-5']) assert.ok(!rut.matches(bad, '123456785'), bad);
  assert.ok(rut.matches('10.000.013-k', '10000013K'), 'lowercase k from a mask');
  assert.ok(!rut.matches('10.000.013', '10000013K'), 'the K got lost');

  const email = usernameKindOf({ usernameKind: 'email' });
  assert.equal(email.normalize('  Test.User@Example.test '), 'Test.User@Example.test');
  for (const bad of ['user', 'user@', '@example.test', 'test user@example.test', '']) assert.equal(email.normalize(bad), null, bad);
  assert.ok(email.matches('test.user@example.test', 'Test.User@Example.test'), 'the site lowercases it');
  assert.ok(!email.matches('test.user@example.tes', 'Test.User@Example.test'));
  assert.equal(email.attrs.type, 'email');
  assert.equal(email.attrs.inputmode, 'email');

  const num = usernameKindOf({ usernameKind: 'number' });
  assert.equal(num.normalize(' 12.345-678 '), '12345678');
  assert.equal(num.normalize('12a45'), null);
  assert.ok(num.matches('12 345 678', '12345678'));
  assert.ok(!num.matches('1234567', '12345678'));
  assert.equal(num.attrs.inputmode, 'numeric');

  const text = usernameKindOf({ usernameKind: 'text' });
  assert.equal(text, usernameKindOf({}), 'no usernameKind means text');
  assert.equal(text.normalize('  user.1 '), 'user.1');
  assert.equal(text.normalize('   '), null);
  assert.ok(text.matches('user.1', 'user.1'));
  assert.ok(!text.matches('user.', 'user.1'));
  for (const k of ['text', 'rut', 'email', 'number']) assert.equal(usernameKindOf({ usernameKind: k }).attrs.autocomplete, 'username');
});

test('config: per-site usernameKind and inputMode', () => {
  const base = {
    id: 'fields',
    origin: 'https://www.example.com',
    selectors: { username: '#u', password: '#p', submit: '#s', success: '#ok' },
    sessionCookies: ['sid'],
  };
  assert.equal(validateSite(base).usernameKind, 'text');
  assert.equal(validateSite(base).inputMode, 'fill');
  assert.equal(validateSite({ ...base, usernameKind: 'email', inputMode: 'type' }).inputMode, 'type');
  assert.throws(() => validateSite({ ...base, usernameKind: 'phone' }), /usernameKind/);
  assert.throws(() => validateSite({ ...base, inputMode: 'paste' }), /inputMode/);
});

// ---- "Remember on this Mac" -------------------------------------------------------------------

test('vault: encrypts per site (AES-GCM), won’t open for another site or when tampered with, 700/600, and survives a restart', () => {
  const base = tmpRoot('unit-vault');
  const dir = path.join(base, 'remembered');
  try {
    const v = new Vault({ dir });
    const creds = { username: canary.rut, password: canary.password };
    const blob = v.seal('site-a', creds);
    assert.ok(blob && blob.iv && blob.ct && blob.tag);
    assert.deepEqual(v.unseal('site-a', blob), creds);
    assert.equal(v.unseal('site-b', blob), null, 'one site’s blob does not work for another');
    const ct = Buffer.from(blob.ct, 'base64');
    ct[0] ^= 1;
    assert.equal(v.unseal('site-a', { ...blob, ct: ct.toString('base64') }), null, 'a tampered blob does not open');
    assert.ok(v.commit('site-a', blob));
    const mode = (p) => fs.statSync(p).mode & 0o777;
    assert.equal(mode(dir), 0o700);
    assert.equal(mode(path.join(dir, 'vault.json')), 0o600);
    assert.equal(mode(path.join(dir, 'key')), 0o600);
    for (const f of fs.readdirSync(dir)) assert.deepEqual(scanBuffer(fs.readFileSync(path.join(dir, f)), secrets, 'vault'), [], `${f} stores the secret in the clear`);
    const again = new Vault({ dir });
    assert.ok(again.has('site-a'));
    assert.deepEqual(again.open('site-a'), creds, 'after a restart it opens with the same key');
  } finally {
    rm(base);
  }
});

test('vault: cap on automatic sign-ins per 24 h, and approval after one that failed', () => {
  const base = tmpRoot('unit-vault2');
  try {
    let now = 1_000_000;
    const v = new Vault({ dir: path.join(base, 'r'), maxAutoPerDay: 2, now: () => now });
    v.commit('s', v.seal('s', { username: 'user1', password: 'password1' }));
    assert.deepEqual(v.autoCheck('s'), { ok: true });
    v.noteAutoStart('s');
    v.noteAutoStart('s');
    assert.deepEqual(v.autoCheck('s'), { ok: false, reason: 'daily_limit' });
    now += 24 * 3600 * 1000;
    assert.deepEqual(v.autoCheck('s'), { ok: true }, 'released after 24 h');
    v.noteResult('s', { auto: true, ok: false, state: 'failed', code: 'login_timeout' });
    assert.deepEqual(v.autoCheck('s'), { ok: false, reason: 'last_auto_failed' });
    v.noteResult('s', { auto: false, ok: true, state: 'delivered' });
    assert.deepEqual(v.autoCheck('s'), { ok: true }, 'an approved sign-in that succeeds re-enables it');
    assert.deepEqual(v.autoCheck('other'), { ok: false, reason: null });
  } finally {
    rm(base);
  }
});

test('vault: when a request ends it saves, forgets or asks for approval depending on the result', () => {
  const base = tmpRoot('unit-vault3');
  try {
    const v = new Vault({ dir: path.join(base, 'r') });
    const seal = () => v.seal('s', { username: 'user1', password: 'password1' });
    const mk = (o) => ({ id: 'req_abcdefghijkl', site: { id: 's' }, auto: false, rememberBlob: null, deviceHash: null, ...o });
    // Approved with "Remember" ticked: saved only if it succeeded.
    let extra = { error: { code: 'login_rejected' } };
    finishRemember(v, mk({ rememberBlob: seal() }), 'failed', extra);
    assert.equal(v.has('s'), false);
    extra = { result: { delivered_cookies: ['x'] } };
    finishRemember(v, mk({ rememberBlob: seal(), deviceHash: 'a'.repeat(64) }), 'delivered', extra);
    assert.equal(v.has('s'), true);
    assert.equal(extra.result.remembered, true);
    assert.ok(v.deviceValid('a'.repeat(64)), 'the phone that approved opens the history');
    assert.ok(!v.deviceValid('b'.repeat(64)));
    // Automatic sign-in rejected by the site: forgotten, and approval is requested.
    extra = { error: { code: 'login_rejected' } };
    finishRemember(v, mk({ auto: true }), 'failed', extra);
    assert.deepEqual(extra.error, { code: 'login_rejected', forgotten: true, fallback: 'approval' });
    assert.equal(v.has('s'), false);
    // Automatic sign-in that fails for another reason: not forgotten, but this time and the next one ask for approval.
    v.commit('s', seal());
    extra = { error: { code: 'login_timeout' } };
    finishRemember(v, mk({ auto: true }), 'failed', extra);
    assert.equal(extra.error.fallback, 'approval');
    assert.equal(v.has('s'), true);
    assert.equal(v.autoCheck('s').reason, 'last_auto_failed');
    // Cancelled by the agent: neutral.
    v.noteResult('s', { auto: false, ok: true, state: 'delivered' });
    extra = { error: { code: 'cancelled_by_agent' } };
    finishRemember(v, mk({ auto: true }), 'cancelled', extra);
    assert.equal(extra.error.fallback, undefined);
    assert.deepEqual(v.autoCheck('s'), { ok: true });
    // The owner cancelled it from the code link: no new link now, but the next one asks for approval.
    extra = { error: { code: 'rejected_by_owner' } };
    finishRemember(v, mk({ auto: true }), 'rejected', extra);
    assert.equal(extra.error.fallback, undefined);
    assert.equal(v.autoCheck('s').reason, 'last_auto_failed');
    // The site exposed the credentials: forgotten.
    extra = { error: { code: 'leak_detected', findings: [] } };
    finishRemember(v, mk({ auto: true }), 'blocked', extra);
    assert.equal(extra.error.forgotten, true);
    assert.equal(v.has('s'), false);
    const types = v.history(50).map((e) => e.type + (e.by ? `:${e.by}` : ''));
    for (const t of ['saved', 'auto_failed', 'forgotten:rejected', 'forgotten:leak']) assert.ok(types.includes(t), `history has ${t}`);
  } finally {
    rm(base);
  }
});

test('vault: a damaged file or an invalid key neither crashes the service nor gets overwritten', () => {
  const base = tmpRoot('unit-vault4');
  const dir = path.join(base, 'r');
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(dir, 'vault.json'), '{not json', { mode: 0o600 });
    const v = new Vault({ dir });
    assert.deepEqual(v.list(), []);
    fs.writeFileSync(path.join(dir, 'key'), 'short\n', { mode: 0o600 });
    assert.equal(v.seal('s', { username: 'u', password: 'p' }), null, 'with an invalid key nothing is remembered');
    assert.equal(fs.readFileSync(path.join(dir, 'key'), 'utf8'), 'short\n', 'the existing key is not overwritten');
  } finally {
    rm(base);
  }
});

test('config: agent.name, remember, per-site remember and browser.locale are validated (remember is off by default)', () => {
  const site = { id: 'site', origin: 'https://www.example.com', selectors: { username: '#u', password: '#p', submit: '#s', success: '#ok' }, sessionCookies: ['sid'] };
  assert.equal(validateSite(site).remember, true);
  assert.equal(validateSite({ ...site, remember: false }).remember, false);
  assert.throws(() => validateSite({ ...site, remember: 'no' }), /remember/);
  const dir = tmpRoot('unit-cfg2');
  try {
    const load = (obj) => {
      const f = path.join(dir, `c${crypto.randomInt(1e9)}.json`);
      fs.writeFileSync(f, JSON.stringify(obj));
      return loadConfig(f);
    };
    const def = load({});
    assert.equal(def.agent.name, 'the agent');
    assert.equal(def.ui.locale, 'en', 'pages are in English by default');
    assert.equal(load({ ui: { locale: 'es' } }).ui.locale, 'es');
    assert.equal(load({ ui: { locale: 'es' } }).agent.name, 'el agente');
    assert.throws(() => load({ ui: { locale: 'fr' } }), /ui\.locale/);
    assert.throws(() => load({ ui: { locale: 'EN' } }), /ui\.locale/);
    assert.equal(def.remember.enabled, false, '"Remember" is off by default');
    assert.equal(def.remember.maxAutoPerDay, 10);
    assert.equal(def.approval.preview, true);
    assert.equal(load({ agent: { name: '  Test Agent ' } }).agent.name, 'Test Agent');
    assert.throws(() => load({ agent: { name: '<b>x</b>' } }), /agent\.name/);
    assert.throws(() => load({ agent: { name: '' } }), /agent\.name/);
    assert.throws(() => load({ remember: { enabled: 'yes' } }), /remember\.enabled/);
    assert.throws(() => load({ remember: { enabled: true, maxAutoPerDay: 0 } }), /maxAutoPerDay/);
    assert.throws(() => load({ remember: { enabled: true, maxAutoPerDay: 51 } }), /maxAutoPerDay/);
    assert.throws(() => load({ remember: { enabled: true, deviceDays: 401 } }), /deviceDays/);
    assert.throws(() => load({ approval: { preview: 'yes' } }), /approval\.preview/);
    // The language of the doorman's own Chrome while it signs in: a language tag, canonicalized; "en-US" by default.
    assert.equal(def.browser.locale, 'en-US');
    assert.equal(load({ browser: { locale: 'es-cl' } }).browser.locale, 'es-CL');
    assert.throws(() => load({ browser: { locale: 'english' } }), /browser\.locale/);
    assert.throws(() => load({ browser: { locale: 123 } }), /browser\.locale/);
  } finally {
    rm(dir);
  }
});

test('strings: "en" and "es" have the same keys, with the agent’s name and every username kind', () => {
  assert.equal(DEFAULT_LOCALE, 'en');
  assert.deepEqual([...LOCALES], ['en', 'es']);
  // Shape of the catalog: the nested keys and the type of each value (string, function or list).
  const shape = (v, where = '') => {
    if (Array.isArray(v)) return [`${where}[${v.length}]`];
    if (v && typeof v === 'object') return Object.keys(v).sort().flatMap((k) => shape(v[k], `${where}.${k}`));
    return [`${where}:${typeof v}${typeof v === 'function' ? v.length : ''}`];
  };
  const en = messagesFor('en', 'Test Agent');
  const es = messagesFor('es', 'Test Agent');
  assert.deepEqual(shape(en), shape(es));
  for (const m of [en, es]) {
    for (const k of USERNAME_KINDS) for (const f of ['label', 'noun', 'error']) assert.ok(m.fields[k][f], `fields.${k}.${f} (${m.lang})`);
    assert.ok(m.fields.rut.hint && m.fields.rut.title, 'the RUT field has a hint');
    for (const [, msg] of Object.values(m.final)) assert.equal(typeof msg, 'string');
  }
  assert.equal(en.lang, 'en');
  assert.equal(en.fields.text.label, 'Username');
  assert.equal(en.final.delivered[1], 'The session is open in Test Agent’s Chrome. You can close this page.');
  // The "es" locale is part of the product: its strings stay in Spanish.
  assert.equal(es.final.delivered[1], 'La sesión quedó abierta en el Chrome de Test Agent. Puedes cerrar esta página.');
  // Without a name: each language's generic one, with its own grammar.
  assert.equal(messagesFor('en').final.expired[1], 'The request expired. Ask the agent for a new one.');
  assert.equal(messagesFor('es').final.expired[1], 'La solicitud venció. Pídele al agente una nueva.');
  assert.equal(messagesFor('es').reasons.handoff_failed, 'No se pudo dejar la sesión en el Chrome del agente. Revisa que esté abierto.');
  assert.equal(messagesFor('xx', 'R').lang, 'en', 'an unknown language falls back to the default');
});
