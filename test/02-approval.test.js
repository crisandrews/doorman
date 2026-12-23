// Approval page and agent API: attributes for a password manager, CSRF, single use, expiry, Host/Origin checks
// and refusal of sites that are not registered (e.g. a lookalike).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  tmpRoot,
  rm,
  makeCanary,
  startFakeSite,
  startLookalike,
  startTargetChrome,
  brokerConfig,
  startBroker,
  apiClient,
  waitTerminal,
  httpPhone,
  independentFind,
  rawRequest,
} from './harness.js';
import { clearCookies } from '../src/cdp.js';
import { ocrPng } from '../src/ocr.js';
import { RUT_PATTERN } from '../src/fields.js';

let root, fake, lookalike, target, broker, api;
const token = crypto.randomBytes(32).toString('base64url');
const canary = makeCanary();

before(async () => {
  root = tmpRoot('approval');
  lookalike = await startLookalike();
  fake = await startFakeSite({
    users: [{ rut: canary.rut, password: canary.password, name: 'Test Holder', sms: false }],
    lookalikeOrigin: lookalike.origin,
  });
  target = await startTargetChrome(path.join(root, 'target-chrome'));
  broker = await startBroker({
    dir: path.join(root, 'doorman'),
    config: brokerConfig({ dataDir: path.join(root, 'doorman', 'data'), fake, target, keepProfile: false }),
    token,
  });
  api = apiClient(broker, token);
});

after(async () => {
  await broker?.stop();
  await target?.stop();
  await fake?.close();
  await lookalike?.close();
  rm(root);
});

const newRequest = async (body = { site: 'fake-bank' }) => {
  const r = await api('POST', '/v1/login_request', body);
  assert.equal(r.status, 201);
  return r.json;
};

test('API: requires a Bearer token and a loopback Host', async () => {
  const noAuth = await fetch(broker.api + '/v1/sites');
  assert.equal(noAuth.status, 401);
  const wrong = await fetch(broker.api + '/v1/sites', { headers: { authorization: 'Bearer ' + 'x'.repeat(43) } });
  assert.equal(wrong.status, 401);
  const ok = await api('GET', '/v1/sites');
  assert.equal(ok.status, 200);
  assert.ok(ok.json.sites.some((s) => s.id === 'fake-bank'));
  const badHost = await rawRequest(broker.api + '/v1/sites', { headers: { host: 'evil.example', authorization: `Bearer ${token}` } });
  assert.equal(badHost.status, 421);
});

test('API: refuses sites that are not registered, URLs and lookalikes', async () => {
  for (const site of ['fake-bank-spoof', fake.origin + '/login', lookalike.origin + '/login', 'FAKE-BANK', '', null, 42, '../fake-bank']) {
    const r = await api('POST', '/v1/login_request', { site });
    assert.equal(r.status, 404, `should have refused ${JSON.stringify(site)}`);
    assert.equal(r.json.error, 'site_not_registered');
  }
  for (const body of [null, 'fake-bank', ['fake-bank']]) {
    const r = await api('POST', '/v1/login_request', body);
    assert.equal(r.status, 400, `invalid body ${JSON.stringify(body)}`);
  }
  // A site that isn't registered can't be proposed either unless newSites is on (it is off by default).
  const proposal = { id: 'lookalike', origin: lookalike.origin, selectors: { username: '#rut', password: '#password', submit: '#sign-in', success: '#welcome' }, sessionCookies: ['fb_session'] };
  for (const body of [{ new_site: proposal }, { site: 'lookalike', new_site: proposal }, { site: 'fake-bank', new_site: { ...proposal, id: 'fake-bank' } }]) {
    const r = await api('POST', '/v1/login_request', body);
    assert.equal(r.status, 403, JSON.stringify(r.json));
    assert.equal(r.json.error, 'new_sites_disabled');
  }
  const sites = await api('GET', '/v1/sites');
  assert.deepEqual(sites.json.new_sites, { enabled: false });
  assert.ok(sites.json.sites.every((s) => s.learned === false));
  assert.equal((await api('POST', '/v1/sites/fake-bank/forget_site')).status, 409);
  assert.equal((await api('POST', '/v1/sites/lookalike/forget_site')).status, 404);
  const badAction = await api('POST', '/v1/login_request', { site: 'fake-bank', mode: 'action', action: 'transfer' });
  assert.equal(badAction.status, 400);
  assert.equal(badAction.json.error, 'action_not_registered');
  assert.equal(lookalike.received.length, 0, 'the lookalike site must receive nothing');
});

test('approval: form with autocomplete for a password manager, CSRF and safe headers', async () => {
  const req = await newRequest();
  const phone = httpPhone(req.approval_url);
  const g = await phone.open();
  assert.equal(g.status, 200);
  assert.match(g.text, /<input id="username" name="username" type="text" autocomplete="username"/);
  assert.match(g.text, /<input id="password" name="password" type="password" autocomplete="current-password"/);
  assert.match(g.text, /<input type="hidden" name="csrf" value="[A-Za-z0-9_-]{40,}">/);
  assert.match(g.text, /Fake Bank \(test\)/);
  const csp = g.headers.get('content-security-policy');
  assert.match(csp, /default-src 'none'.*form-action 'self'.*frame-ancestors 'none'/);
  // Screenshots are embedded: only data: images are allowed, nothing loaded from anywhere else.
  assert.match(csp, /(^|; )img-src data:;/);
  assert.doesNotMatch(csp, /img-src[^;]*(http|\*|'self'|blob)/);
  // A site with a RUT: it is accepted with or without dots and hyphen (the browser checks the shape; the doorman, the check digit).
  assert.match(g.text, /<label for="username">RUT<\/label>/);
  assert.ok(g.text.includes(` pattern="${RUT_PATTERN}"`), 'the RUT field has a pattern');
  // Browsers compile pattern with the v flag: it must be valid that way and must not block a well-formed RUT.
  const re = new RegExp(`^(?:${RUT_PATTERN})$`, 'v');
  for (const ok of ['12.345.678-5', '123456785', '12345678-5', '12 345 678 - 5', '1.234.567-4', '10.000.013-k', '012.345.678-5']) assert.ok(re.test(ok), ok);
  for (const bad of ['abc', '12.345.678-5x', '1234567', 'user@example.com']) assert.ok(!re.test(bad), bad);
  assert.equal(g.headers.get('cache-control'), 'no-store, max-age=0');
  assert.equal(g.headers.get('x-frame-options'), 'DENY');
  assert.equal(g.headers.get('referrer-policy'), 'same-origin');
  assert.doesNotMatch(g.text, /<script/i, 'the approval page has no JavaScript');
  assert.doesNotMatch(g.text, /id="remember"/, 'without remember.enabled "Remember" is not offered');
  const sc = g.setCookie.join('\n');
  assert.match(sc, /doorman_v=[A-Za-z0-9_-]+; HttpOnly; SameSite=Strict; Path=\/a\//);
  await api('POST', `/v1/requests/${req.request_id}/cancel`);
});

// Before approving, the form shows what the site's sign-in page looks like and the real address it ended up at (the
// doorman's Chrome takes it when the request is created, without typing anything). It doesn't go to the API and the
// site receives nothing.
test('preview: the form shows the site’s sign-in page and its real address before approving', async () => {
  const before = fake.stats.logins + fake.stats.failedLogins;
  const req = await newRequest();
  const t0 = Date.now();
  const g = await httpPhone(req.approval_url).open();
  assert.ok(Date.now() - t0 < 6000, `the form took ${Date.now() - t0} ms`);
  const m = /<img class="shot" alt="Preview of the sign-in page \(Fake Bank \(test\)\)" src="data:image\/jpeg;base64,([A-Za-z0-9+/=]+)">/.exec(g.text);
  assert.ok(m, 'shows the preview');
  assert.match(await ocrPng(Buffer.from(m[1], 'base64')), /Fake Bank/, 'the preview is the site’s sign-in page');
  assert.ok(g.text.includes(`<p class="host-note">Verified address</p><p class="host-addr">${new URL(fake.origin).host}</p>`), 'shows the verified address');
  assert.match(g.text, /<b>Test Agent<\/b> wants to sign in to/);
  const st = await api('GET', `/v1/requests/${req.request_id}`);
  assert.doesNotMatch(JSON.stringify(st.json) + JSON.stringify(req), /data:image|jpeg|screenshot/i, 'the API does not carry the preview');
  assert.equal(fake.stats.logins + fake.stats.failedLogins, before, 'the preview sends nothing to the site');
  await api('POST', `/v1/requests/${req.request_id}/cancel`);
});

test('preview: if the site leads to another origin, it warns before approving and sends it nothing', async () => {
  const n = lookalike.received.length;
  const req = await newRequest({ site: 'bank-redirects' });
  const g = await httpPhone(req.approval_url).open();
  assert.match(g.text, /<p class="alert">The site redirected to an address that isn’t registered\./);
  assert.doesNotMatch(g.text, /data:image/);
  // As in the sign-in: Chrome follows the redirect with a GET (Playwright doesn't intercept the target of a
  // redirect), the doorman sees the origin and stops. Nothing is typed into or sent to the lookalike.
  assert.deepEqual(lookalike.received.slice(n).filter((x) => x.method !== 'GET'), [], 'the lookalike site receives no submissions');
  await api('POST', `/v1/requests/${req.request_id}/cancel`);
});

test('preview: with a slow site, the form waits about 4 s at most', async () => {
  const req = await newRequest({ site: 'bank-slow-load' });
  const t0 = Date.now();
  const g = await httpPhone(req.approval_url).open();
  const ms = Date.now() - t0;
  assert.equal(g.status, 200);
  assert.ok(ms < 5500, `the form took ${ms} ms`);
  assert.match(g.text, /Preview of the sign-in page|wasn’t ready in time/);
  await api('POST', `/v1/requests/${req.request_id}/cancel`);
});

test('approval: CSRF, binding cookie, Origin and Content-Type are checked', async () => {
  const req = await newRequest();
  const phone = httpPhone(req.approval_url);
  const g = await phone.open();
  const csrf = phone.csrfOf(g.text);
  const creds = { username: canary.rut, password: canary.password };
  // 1) without the binding cookie (another browser that copied the form)
  const other = httpPhone(req.approval_url);
  assert.equal((await other.request('POST', other.path, { csrf, ...creds })).status, 403);
  // 2) wrong CSRF
  assert.equal((await phone.request('POST', phone.path, { csrf: 'x'.repeat(43), ...creds })).status, 403);
  // 3) Origin of another site
  assert.equal((await phone.request('POST', phone.path, { csrf, ...creds }, { origin: 'https://evil.example' })).status, 403);
  // 4) null Origin
  assert.equal((await phone.request('POST', phone.path, { csrf, ...creds }, { origin: 'null' })).status, 403);
  const st = await api('GET', `/v1/requests/${req.request_id}`);
  assert.equal(st.json.state, 'pending', 'invalid attempts do not use up the link');
  // 5) a different Host (DNS rebinding)
  const rb = await rawRequest(req.approval_url, { headers: { host: 'evil.example' } });
  assert.equal(rb.status, 421);
  // 6) a Content-Type other than a form (5th failed attempt → the request is rejected)
  const ct = await phone.request('POST', phone.path, { csrf, ...creds }, { 'content-type': 'text/plain' });
  assert.equal(ct.status, 403);
  await phone.request('POST', phone.path, { csrf: 'z'.repeat(43), ...creds });
  const st2 = await api('GET', `/v1/requests/${req.request_id}`);
  assert.equal(st2.json.state, 'rejected');
  assert.equal(st2.json.error.code, 'too_many_failures');
  const after5 = await phone.request('POST', phone.path, { csrf, ...creds });
  assert.equal(after5.status, 410);
  assert.equal(fake.stats.logins + fake.stats.failedLogins, 0, 'no attempt reached the site');
  for (const b of [...phone.bodies, ...other.bodies]) assert.deepEqual(independentFind(b, canary), [], 'a response repeated the canary');
});

test('approval: an expired link is refused (GET and POST)', async () => {
  const req = await newRequest({ site: 'fake-bank', ttl_seconds: 1 });
  const phone = httpPhone(req.approval_url);
  const g = await phone.open();
  assert.equal(g.status, 200);
  const csrf = phone.csrfOf(g.text);
  await new Promise((r) => setTimeout(r, 1600));
  const p = await phone.request('POST', phone.path, { csrf, username: canary.rut, password: canary.password });
  assert.equal(p.status, 410);
  assert.match(p.text, /Link expired/);
  assert.equal((await phone.open()).status, 410);
  const st = await api('GET', `/v1/requests/${req.request_id}`);
  assert.equal(st.json.state, 'expired');
  assert.equal(st.json.error.code, 'approval_expired');
  assert.equal(fake.stats.logins, 0);
});

test('approval: a link already used is refused; link previews don’t burn it', async () => {
  await clearCookies(target.cdpUrl);
  const req = await newRequest();
  // A link preview (e.g. the one a chat app shows) opens the link without submitting anything: it doesn't use it up.
  const preview = httpPhone(req.approval_url);
  assert.equal((await preview.open()).status, 200);
  const phone = httpPhone(req.approval_url);
  const { final } = await phone.approve({ username: canary.rut, password: canary.password });
  assert.match(final.text, /Done/);
  const st = await waitTerminal(api, req.request_id);
  assert.equal(st.state, 'delivered');
  assert.deepEqual(st.result.delivered_cookies, ['fb_session']);
  // reuse: same browser, another browser, and resubmitting the old form
  assert.equal((await phone.open()).status, 410);
  assert.equal((await httpPhone(req.approval_url).open()).status, 410);
  const csrfPreview = preview.csrfOf(preview.bodies[0]);
  const re = await preview.request('POST', preview.path, { csrf: csrfPreview, username: canary.rut, password: canary.password });
  assert.equal(re.status, 410);
  assert.equal(fake.stats.logins, 1, 'the site received exactly one sign-in');
  // the temporary profile of the doorman's Chrome was deleted at the end and there was no inspection copy
  const leftovers = fs.readdirSync(path.join(broker.dataDir, 'tmp')).filter((n) => /playwright|chrom/i.test(n));
  assert.deepEqual(leftovers, [], 'a profile of the doorman’s browser was left behind');
  assert.ok(!fs.existsSync(path.join(broker.dataDir, 'inspection')), 'there must be no inspection copy');
});

test('approval: unknown token → 404; rejecting from the phone works', async () => {
  const fakeUrl = new URL(broker.approval);
  fakeUrl.pathname = '/a/' + crypto.randomBytes(32).toString('base64url');
  assert.equal((await fetch(fakeUrl)).status, 404);
  const req = await newRequest();
  const phone = httpPhone(req.approval_url);
  const g = await phone.open();
  const r = await phone.request('POST', `${phone.path}/reject`, { csrf: phone.csrfOf(g.text) });
  assert.equal(r.status, 200);
  const st = await api('GET', `/v1/requests/${req.request_id}`);
  assert.equal(st.json.state, 'rejected');
  assert.equal((await phone.open()).status, 410);
});

test('API: one active request per site', async () => {
  const a = await newRequest();
  const b = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  assert.equal(b.status, 409);
  await api('POST', `/v1/requests/${a.request_id}/cancel`);
  const c = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  assert.equal(c.status, 201);
  await api('POST', `/v1/requests/${c.json.request_id}/cancel`);
});

// The password manager fills in the RUT with dots and hyphen, but by hand it is typed without a format. If the check
// digit doesn't match, the doorman says so without using up the link or repeating what was typed.
test('approval: an invalid RUT doesn’t use up the link or repeat what was typed; without a format it still signs in', async () => {
  await clearCookies(target.cdpUrl);
  const before = { logins: fake.stats.logins, failed: fake.stats.failedLogins };
  const req = await newRequest();
  const phone = httpPhone(req.approval_url);
  const g = await phone.open();
  const csrf1 = phone.csrfOf(g.text);
  const dv = canary.rut.slice(-1);
  const badRut = canary.rutBody + (dv === '0' ? '1' : '0');
  const bad = await phone.request('POST', phone.path, { csrf: csrf1, username: badRut, password: canary.password });
  assert.equal(bad.status, 422);
  assert.match(bad.text, /That RUT isn’t valid/);
  assert.deepEqual(independentFind(bad.text, canary), [], 'the notice repeats neither the RUT nor the password');
  const csrf2 = phone.csrfOf(bad.text);
  assert.ok(csrf2 && csrf2 !== csrf1, 'a new form with a new CSRF');
  assert.equal((await api('GET', `/v1/requests/${req.request_id}`)).json.state, 'pending', 'the link is still alive');
  assert.deepEqual({ logins: fake.stats.logins, failed: fake.stats.failedLogins }, before, 'the invalid RUT did not reach the site');

  // Now the valid RUT without dots or hyphen, the way it is typed by hand.
  const ok = await phone.request('POST', phone.path, { csrf: csrf2, username: canary.rut.replace('-', ''), password: canary.password });
  assert.equal(ok.status, 303);
  // The progress page answers quickly (it doesn't sit still until the end) and shows the steps.
  const t0 = Date.now();
  let page = await phone.request('GET', `${phone.path}/status`);
  assert.ok(Date.now() - t0 < 4000, `the progress page took ${Date.now() - t0} ms`);
  if (/http-equiv="refresh"/.test(page.text)) {
    assert.match(page.text, /<ol class="steps"><li class="done"><span class="icon" aria-hidden="true"><svg[^>]*>.*?<\/svg><\/span><span class="text"><span class="vh">Done: <\/span>Approved<\/span><\/li>/);
    assert.doesNotMatch(page.text, /class="result-title"/, 'progress is not mistaken for a result');
  }
  const deadline = Date.now() + 60000;
  while (/http-equiv="refresh"/.test(page.text) && Date.now() < deadline) page = await phone.request('GET', `${phone.path}/status`);
  assert.match(page.text, /<section class="card hero tone-ok">.*<h1 class="result-title">Done<\/h1>/);
  assert.equal((page.text.match(/<li class="done">/g) || []).length, 5, 'all 5 steps done');
  // The screenshot of the sign-in page (before typing): it shows the site and not the canary.
  const imgs = [...page.text.matchAll(/<img class="shot" alt="[^"]*" src="data:image\/jpeg;base64,([A-Za-z0-9+/=]+)">/g)];
  assert.equal(imgs.length, 1, 'shows the screenshot of the sign-in page');
  const ocr = await ocrPng(Buffer.from(imgs[0][1], 'base64'));
  assert.match(ocr, /Fake Bank/, 'the screenshot is the site’s sign-in page');
  assert.deepEqual(independentFind(ocr, canary), [], 'canary in the screenshot');
  const st = await waitTerminal(api, req.request_id);
  assert.equal(st.state, 'delivered');
  assert.doesNotMatch(JSON.stringify(st), /data:image|jpeg|shots|screenshot/i, 'the agent API carries no screenshots');
  assert.equal(fake.stats.logins, before.logins + 1);
  for (const b of phone.bodies) assert.deepEqual(independentFind(b, canary), [], 'a response repeated the canary');
});

test('approval: the username is asked for according to its kind (email) and an invalid value doesn’t use up the link', async () => {
  const req = await newRequest({ site: 'fake-email' });
  const phone = httpPhone(req.approval_url);
  const g = await phone.open();
  assert.match(g.text, /<label for="username">Email<\/label>/);
  assert.match(g.text, /<input id="username" name="username" type="email" inputmode="email" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" maxlength="256" required>/);
  assert.match(g.text, /<input id="password" name="password" type="password" autocomplete="current-password" autocapitalize="none" autocorrect="off" spellcheck="false" maxlength="256" required>/);
  const bad = await phone.request('POST', phone.path, { csrf: phone.csrfOf(g.text), username: 'not-an-email', password: canary.password });
  assert.equal(bad.status, 422);
  assert.match(bad.text, /That email isn’t valid\./);
  assert.ok(!bad.text.includes('not-an-email'), 'does not repeat what was typed');
  assert.deepEqual(independentFind(bad.text, canary), []);
  assert.equal((await api('GET', `/v1/requests/${req.request_id}`)).json.state, 'pending', 'the link is still alive');
  await api('POST', `/v1/requests/${req.request_id}/cancel`);
});

test('API: the reason is optional, a single line, and shown escaped on the approval page', async () => {
  for (const reason of [42, ['x'], '', '   ', 'a'.repeat(141), 'two\nlines', 'tab\tx', 'right\u202eleft', 'zero\u200bwidth']) {
    const r = await api('POST', '/v1/login_request', { site: 'fake-bank', reason });
    assert.equal(r.status, 400, `should have refused ${JSON.stringify(reason)}`);
    assert.equal(r.json.error, 'bad_reason');
  }
  const reason = `  Check the <b>monthly</b> & "statement" for 'today'  `;
  const req = await newRequest({ site: 'fake-bank', reason });
  assert.equal(req.reason, reason.trim(), 'the API returns it trimmed');
  const g = await httpPhone(req.approval_url).open();
  assert.match(g.text, /<p class="label">Reason given by Test Agent<\/p><p class="reason-text">Check the &lt;b&gt;monthly&lt;\/b&gt; &amp; &quot;statement&quot; for &#39;today&#39;<\/p>/);
  assert.doesNotMatch(g.text, /<b>monthly/);
  await api('POST', `/v1/requests/${req.request_id}/cancel`);
  // 140 characters, counted as characters and not bytes (each of these takes two bytes in UTF-8).
  const max = await api('POST', '/v1/login_request', { site: 'fake-bank', reason: 'ñ'.repeat(140) });
  assert.equal(max.status, 201, '140 characters fit');
  await api('POST', `/v1/requests/${max.json.request_id}/cancel`);
  const none = await newRequest();
  assert.equal(none.reason, null);
  assert.doesNotMatch((await httpPhone(none.approval_url).open()).text, /Reason given by/);
  await api('POST', `/v1/requests/${none.request_id}/cancel`);
});

test('language: pages are in English by default and in Spanish with ui.locale "es"', async () => {
  // By default (no ui.locale): English.
  const en = await newRequest({ site: 'fake-bank', reason: 'Check the balance' });
  const enPage = await httpPhone(en.approval_url).open();
  assert.match(enPage.text, /<html lang="en">/);
  assert.match(enPage.text, /<button id="approve" type="submit">Approve and sign in<\/button>/);
  assert.match(enPage.text, /<label for="password">Password<\/label>/);
  assert.match(enPage.text, /Chilean ID number\. Dots and hyphen are optional\./);
  await api('POST', `/v1/requests/${en.request_id}/cancel`);
  // Another doorman with ui.locale "es" (no preview: it opens no browser).
  const esToken = crypto.randomBytes(32).toString('base64url');
  const dir = path.join(root, 'doorman-es');
  const es = await startBroker({
    dir,
    config: { ...brokerConfig({ dataDir: path.join(dir, 'data'), fake, target, preview: false }), ui: { locale: 'es' } },
    token: esToken,
  });
  try {
    const esApi = apiClient(es, esToken);
    const r = await esApi('POST', '/v1/login_request', { site: 'fake-bank', reason: 'Check the balance' });
    assert.equal(r.status, 201);
    const phone = httpPhone(r.json.approval_url);
    const g = await phone.open();
    assert.equal(g.status, 200);
    assert.match(g.text, /<html lang="es">/);
    assert.match(g.text, /<p class="brand"><svg[\s\S]*?<\/svg>Doorman<\/p>/);
    assert.match(g.text, /<b>Test Agent<\/b> pide entrar a/);
    assert.match(g.text, /<p class="host-note">Sitio registrado<\/p>/);
    assert.match(g.text, /<p class="label">Para qué, según Test Agent<\/p><p class="reason-text">Check the balance<\/p>/);
    assert.match(g.text, /La sesión ya abierta \(solo cookies\) al Chrome de Test Agent\./);
    assert.match(g.text, /<label for="username">RUT<\/label>\n<p class="hint">Con o sin puntos y guion, como prefieras\.<\/p>/);
    assert.match(g.text, /<label for="password">Clave<\/label>/);
    assert.match(g.text, /<button id="approve" type="submit">Aprobar y entrar<\/button>/);
    assert.match(g.text, /<button id="reject" type="submit" class="secondary">Rechazar<\/button>/);
    assert.doesNotMatch(g.text, /Approve|Reject|Password|wants to sign in/);
    const bad = await phone.request('POST', phone.path, { csrf: phone.csrfOf(g.text), username: '11.111.111-2', password: 'x' });
    assert.equal(bad.status, 422);
    assert.match(bad.text, /Ese RUT no es válido/);
    const rej = await phone.request('POST', `${phone.path}/reject`, { csrf: phone.csrfOf(bad.text) });
    assert.equal(rej.status, 200);
    assert.match(rej.text, /<h1 class="result-title">Rechazado<\/h1><p class="hero-msg">No se hizo nada\. Puedes cerrar esta página\.<\/p>/);
    const gone = await phone.open();
    assert.equal(gone.status, 410);
    assert.match(gone.text, /Enlace ya usado/);
  } finally {
    await es.stop();
  }
});

test('doorman outputs without the canary (stdout, stderr, logs, files)', async () => {
  for (const [name, buf] of [
    ['stdout', broker.stdout()],
    ['stderr', broker.stderr()],
    ['log', fs.readFileSync(path.join(broker.dataDir, 'logs', 'doorman.log'))],
  ]) {
    assert.deepEqual(independentFind(buf, canary), [], `canary in ${name}`);
    assert.ok(!buf.toString('utf8').includes('/a/'), `the link token showed up in ${name}`);
  }
});
