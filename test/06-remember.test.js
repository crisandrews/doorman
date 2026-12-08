// "Remember on this Mac": the password is stored encrypted only if the owner ticks the box and the sign-in succeeds;
// the next time the doorman signs in without approval (auto: true) and the agent never sees the password. Daily cap,
// a rejected password (it is forgotten and approval comes back), an SMS code with its own link, a history that only
// opens on the phone that approved, "Forget" from the history and from the API, and nothing of the canary in outputs
// or files.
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
  startTargetChrome,
  brokerConfig,
  startBroker,
  apiClient,
  waitTerminal,
  httpPhone,
  inspectTarget,
  independentFind,
  scanDirIndependent,
  rawRequest,
} from './harness.js';
import { clearCookies } from '../src/cdp.js';

let root, fake, target, broker, api, config;
const token = crypto.randomBytes(32).toString('base64url');
const U = makeCanary(); // without SMS
const S = makeCanary(); // with SMS
const userU = { rut: U.rut, password: U.password, name: 'Remembered Holder', sms: false };
const userS = { rut: S.rut, password: S.password, name: 'SMS Holder', sms: true };
const MAX_AUTO = 3;
const apiResponses = [];
const pages = [];
let ownerPhone = null; // the "phone" that approved with "Remember" ticked (it holds the history cookie)

const vaultDir = () => path.join(broker.dataDir, 'remembered');
const noCanary = (data, label) => {
  for (const c of [U, S]) assert.deepEqual(independentFind(data, c), [], `canary in ${label}`);
};

async function startDoorman() {
  broker = await startBroker({ dir: path.join(root, 'doorman'), config, token });
  const raw = apiClient(broker, token);
  api = async (...args) => {
    const r = await raw(...args);
    apiResponses.push(JSON.stringify(r.json));
    return r;
  };
}

before(async () => {
  root = tmpRoot('remember');
  fake = await startFakeSite({ users: [userU, userS] });
  target = await startTargetChrome(path.join(root, 'target-chrome'));
  config = brokerConfig({ dataDir: path.join(root, 'doorman', 'data'), fake, target, remember: { enabled: true, maxAutoPerDay: MAX_AUTO } });
  await startDoorman();
});

after(async () => {
  await broker?.stop();
  await target?.stop();
  await fake?.close();
  rm(root);
});

const sites = async () => Object.fromEntries((await api('GET', '/v1/sites')).json.sites.map((s) => [s.id, s.remembered]));

async function approve(site, user, { remember = false, getSms } = {}) {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site });
  assert.equal(r.status, 201);
  assert.equal(r.json.auto, false);
  const phone = httpPhone(r.json.approval_url);
  const res = await phone.approve({ username: user.rut, password: user.password, remember, getSms });
  pages.push(...phone.bodies);
  const st = await waitTerminal(api, r.json.request_id);
  return { r, phone, st, ...res };
}

async function waitState(id, states, ms = 60000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const r = await api('GET', `/v1/requests/${id}`);
    if (states.includes(r.json?.state)) return r.json;
    await new Promise((x) => setTimeout(x, 200));
  }
  throw new Error(`the request did not reach ${states}`);
}

test('without ticking "Remember" nothing is saved (even though the box is there)', async () => {
  const { r, phone, st, final } = await approve('fake-bank', userU);
  assert.match(phone.bodies[0], /<input id="remember" name="remember" type="checkbox" value="1">/, 'the form offers the box');
  assert.equal(st.state, 'delivered');
  assert.ok(!st.result.remembered);
  assert.doesNotMatch(final.text, /Remembered on this Mac/);
  assert.ok(!phone.jar.has('doorman_owner'), 'no history cookie');
  assert.ok(!fs.existsSync(path.join(vaultDir(), 'vault.json')), 'there is no vault');
  assert.equal((await sites())['fake-bank'], false);
  assert.equal(r.json.auto_skipped, null);
});

test('with "Remember": stored encrypted (700/600, no canary) and the phone gets the history cookie', async () => {
  const { st, final, post, phone } = await approve('fake-bank', userU, { remember: true });
  assert.equal(st.state, 'delivered');
  assert.equal(st.result.remembered, true);
  assert.match(final.text, /<section class="card hero tone-ok">.*<h1 class="result-title">Done<\/h1>/);
  assert.match(final.text, /<b>Remembered on this Mac\.<\/b>/);
  const sc = post.setCookie.join('\n');
  assert.match(sc, /doorman_owner=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/; Max-Age=\d+/);
  ownerPhone = phone;
  const mode = (p) => fs.statSync(p).mode & 0o777;
  assert.equal(mode(vaultDir()), 0o700);
  assert.equal(mode(path.join(vaultDir(), 'vault.json')), 0o600);
  assert.equal(mode(path.join(vaultDir(), 'key')), 0o600);
  const scan = scanDirIndependent(vaultDir(), U);
  assert.equal(scan.files, 2);
  assert.deepEqual(scan.findings, [], 'the canary is not in the clear in the vault');
  const vault = JSON.parse(fs.readFileSync(path.join(vaultDir(), 'vault.json'), 'utf8'));
  assert.deepEqual(Object.keys(vault.sites), ['fake-bank']);
  assert.deepEqual(Object.keys(vault.sites['fake-bank'].blob).sort(), ['ct', 'iv', 'tag']);
  const s = (await api('GET', '/v1/sites')).json;
  assert.equal(s.sites.find((x) => x.id === 'fake-bank').remembered, true);
  assert.match(s.history_url, /\/history$/);
});

test('automatic sign-in: with no approval or link, the session arrives and the agent doesn’t see the password', async () => {
  await clearCookies(target.cdpUrl);
  const logins = fake.stats.logins;
  const r = await api('POST', '/v1/login_request', { site: 'fake-bank', reason: 'Check the account' });
  assert.equal(r.status, 201);
  assert.equal(r.json.auto, true);
  assert.equal(r.json.approval_url, undefined, 'an automatic sign-in carries no link');
  assert.equal(r.json.state, 'logging_in');
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', `state ${st.state}: ${JSON.stringify(st.error)}`);
  assert.equal(st.auto, true);
  assert.equal(fake.stats.logins, logins + 1);
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  assert.ok(/Hello, Remembered Holder/.test(view.dom.text), 'the agent must see the protected page');
  noCanary(JSON.stringify(r.json) + JSON.stringify(st) + view.dom.html + view.finalUrl, 'automatic response or target Chrome');
  const check = broker.logLines().find((l) => l.event === 'leak_check' && l.request_id === r.json.request_id);
  assert.equal(check?.clean, true, 'the automatic sign-in goes through the same leak check');
});

test('history: only with the cookie of the phone that approved; it shows the sign-ins and not the credentials', async () => {
  const h = await ownerPhone.request('GET', '/history');
  assert.equal(h.status, 200);
  pages.push(h.text);
  assert.match(h.text, /Fake Bank \(test\)/);
  assert.match(h.text, /Saved: you approved with “Remember on this Mac” ticked/);
  assert.match(h.text, /Test Agent signed in with the remembered password/);
  assert.match(h.text, /1 of 3 in 24 h/);
  assert.doesNotMatch(h.text, /<script/i);
  assert.match(h.headers.get('content-security-policy'), /default-src 'none'/);
  noCanary(h.text, 'history');
  const stranger = httpPhone(broker.approval + '/history');
  assert.equal((await stranger.request('GET', '/history')).status, 403);
  stranger.jar.set('doorman_owner', crypto.randomBytes(32).toString('base64url'));
  assert.equal((await stranger.request('GET', '/history')).status, 403, 'a made-up cookie does not open the history');
  const bad = await rawRequest(broker.approval + '/history', { headers: { host: 'evil.example', cookie: `doorman_owner=${ownerPhone.jar.get('doorman_owner')}` } });
  assert.equal(bad.status, 421);
});

test('restart: the remembered password still works after the doorman restarts', async () => {
  const jar = new Map(ownerPhone.jar);
  await broker.stop();
  await startDoorman();
  ownerPhone = httpPhone(broker.approval + '/history');
  for (const [k, v] of jar) ownerPhone.jar.set(k, v);
  assert.equal((await sites())['fake-bank'], true);
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  assert.equal(r.json.auto, true);
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', `state ${st.state}: ${JSON.stringify(st.error)}`);
  assert.equal((await ownerPhone.request('GET', '/history')).status, 200, 'the history still opens on the same phone');
});

test(`daily cap: after ${MAX_AUTO} automatic sign-ins in 24 h, approval is requested (auto_skipped)`, async () => {
  await clearCookies(target.cdpUrl);
  const third = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  assert.equal(third.json.auto, true);
  assert.equal((await waitTerminal(api, third.json.request_id)).state, 'delivered');
  const fourth = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  assert.equal(fourth.status, 201);
  assert.equal(fourth.json.auto, false);
  assert.equal(fourth.json.auto_skipped, 'daily_limit');
  assert.match(fourth.json.approval_url, /\/a\//);
  const g = await httpPhone(fourth.json.approval_url).open();
  assert.match(g.text, /today’s limit of automatic sign-ins was reached \(3 in 24 hours\)/);
  await api('POST', `/v1/requests/${fourth.json.request_id}/cancel`);
});

test('changed password: the site rejects the remembered one, the doorman forgets it and asks for approval again', async () => {
  const saved = await approve('bank-two', userU, { remember: true });
  assert.equal(saved.st.result.remembered, true);
  const original = userU.password;
  userU.password = original + 'Z'; // the owner changed the password on the site
  try {
    const failed = fake.stats.failedLogins;
    const r = await api('POST', '/v1/login_request', { site: 'bank-two' });
    assert.equal(r.json.auto, true);
    const st = await waitTerminal(api, r.json.request_id);
    assert.equal(st.state, 'failed');
    assert.equal(st.error.code, 'login_rejected');
    assert.equal(st.error.fallback, 'approval');
    assert.equal(st.error.forgotten, true);
    assert.equal(fake.stats.failedLogins, failed + 1, 'a single attempt with the old password');
    assert.equal((await sites())['bank-two'], false, 'the rejected password was forgotten');
    const again = await api('POST', '/v1/login_request', { site: 'bank-two' });
    assert.equal(again.json.auto, false);
    assert.equal(again.json.auto_skipped, null);
    assert.match(again.json.approval_url, /\/a\//);
    await api('POST', `/v1/requests/${again.json.request_id}/cancel`);
  } finally {
    userU.password = original;
  }
});

test('SMS code during an automatic sign-in: the agent gets otp_url and the owner types the code there', async () => {
  // Another site (each site remembers its own), with the button that is enabled once loaded and a user with an SMS step.
  const saved = await approve('bank-slow-load', userS, { remember: true, getSms: () => fake.takeSms(S.rut) });
  assert.equal(saved.st.state, 'delivered', `state ${saved.st.state}: ${JSON.stringify(saved.st.error)}`);
  assert.equal(saved.st.result.remembered, true);
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'bank-slow-load' });
  assert.equal(r.json.auto, true);
  const waiting = await waitState(r.json.request_id, ['needs_otp', 'failed', 'delivered']);
  assert.equal(waiting.state, 'needs_otp');
  assert.match(waiting.otp_url, /\/a\/[A-Za-z0-9_-]{40,}\/code$/);
  // Another browser (without that view's binding cookie) cannot use the form.
  const link = httpPhone(waiting.otp_url);
  const g = await link.request('GET', link.path);
  pages.push(g.text);
  assert.equal(g.status, 200);
  assert.match(g.text, /<input id="otp" name="otp" type="text" inputmode="numeric" autocomplete="one-time-code"/);
  assert.match(g.text, /signed in with your remembered password/);
  assert.match(g.setCookie.join('\n'), /doorman_v=[A-Za-z0-9_-]+; HttpOnly; SameSite=Strict; Path=\/a\//);
  const csrf = link.csrfOf(g.text);
  const other = httpPhone(waiting.otp_url);
  assert.equal((await other.request('POST', other.path, { csrf, otp: '123456' })).status, 403);
  let code = null;
  for (let i = 0; i < 50 && !code; i++) {
    code = fake.takeSms(S.rut);
    if (!code) await new Promise((x) => setTimeout(x, 100));
  }
  assert.ok(code, 'the site’s SMS arrived');
  const p = await link.request('POST', link.path, { csrf, otp: code });
  assert.equal(p.status, 303);
  const base = link.path.replace(/\/code$/, '');
  let s = await link.request('GET', `${base}/status`);
  const deadline = Date.now() + 60000;
  while (/http-equiv="refresh"/.test(s.text) && Date.now() < deadline) s = await link.request('GET', `${base}/status`);
  pages.push(s.text);
  assert.match(s.text, /<section class="card hero tone-ok">.*<h1 class="result-title">Done<\/h1>/);
  assert.match(s.text, /<li class="done"><span class="icon" aria-hidden="true"><svg[^>]*>.*?<\/svg><\/span><span class="text"><span class="vh">Done: <\/span>Using your remembered password<\/span><\/li>/);
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', `state ${st.state}: ${JSON.stringify(st.error)}`);
  assert.equal(st.otp_url, undefined, 'the code link disappears when it finishes');
  // The code link doesn't work twice: another browser gets 410; the one that used it goes back to its status page.
  assert.equal((await httpPhone(waiting.otp_url).request('GET', link.path)).status, 410, 'the code link does not work twice');
  const again = await link.request('GET', link.path);
  assert.equal(again.status, 303);
  assert.equal(again.headers.get('location'), `${base}/status`);
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  assert.ok(/Hello, SMS Holder/.test(view.dom.text));
});

test('forget: from the history (with CSRF and the phone’s cookie) and from the agent API', async () => {
  const h = await ownerPhone.request('GET', '/history');
  assert.match(h.text, /Bank that enables the button once loaded/);
  const csrf = ownerPhone.csrfOf(h.text);
  // Without the phone's cookie, or with an old CSRF, nothing is forgotten.
  const stranger = httpPhone(broker.approval + '/history');
  assert.equal((await stranger.request('POST', '/history/forget', { csrf, site: 'bank-slow-load' })).status, 403);
  assert.equal((await ownerPhone.request('POST', '/history/forget', { csrf: 'x'.repeat(43), site: 'bank-slow-load' })).status, 403);
  const h2 = await ownerPhone.request('GET', '/history');
  const f = await ownerPhone.request('POST', '/history/forget', { csrf: ownerPhone.csrfOf(h2.text), site: 'bank-slow-load' });
  assert.equal(f.status, 303);
  assert.equal(f.headers.get('location'), '/history?forgotten=1');
  const after = await ownerPhone.request('GET', '/history?forgotten=1');
  assert.match(after.text, /Done: it’s forgotten\./);
  assert.match(after.text, /You forgot it/);
  assert.equal((await ownerPhone.request('POST', '/history/forget', { csrf: ownerPhone.csrfOf(h2.text), site: 'fake-bank' })).status, 403, 'the CSRF token is single-use');
  assert.equal((await sites())['bank-slow-load'], false);
  // The agent can forget (never read or save).
  const a = await api('POST', '/v1/sites/fake-bank/forget');
  assert.deepEqual(a.json, { site: 'fake-bank', forgotten: true });
  assert.deepEqual((await api('POST', '/v1/sites/fake-bank/forget')).json, { site: 'fake-bank', forgotten: false });
  assert.equal((await api('POST', '/v1/sites/does-not-exist/forget')).status, 404);
  assert.ok(Object.values(await sites()).every((v) => v === false), 'no remembered password is left');
  const r = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  assert.equal(r.json.auto, false, 'forgotten: it asks for approval again');
  await api('POST', `/v1/requests/${r.json.request_id}/cancel`);
});

test('excluded site (remember: false): no box, and even if remember=1 is sent nothing is saved', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'bank-no-remember' });
  const phone = httpPhone(r.json.approval_url);
  const g = await phone.open();
  assert.doesNotMatch(g.text, /id="remember"/);
  const p = await phone.request('POST', phone.path, { csrf: phone.csrfOf(g.text), username: U.rut, password: U.password, remember: '1' });
  assert.equal(p.status, 303);
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered');
  assert.ok(!st.result.remembered);
  assert.equal((await sites())['bank-no-remember'], false);
});

test('the doorman’s outputs, responses and files without the canary; the vault only stores encrypted data', async () => {
  const outputs = {
    stdout: broker.stdout(),
    stderr: broker.stderr(),
    log: fs.readFileSync(path.join(broker.dataDir, 'logs', 'doorman.log')),
    'API responses': Buffer.from(apiResponses.join('\n')),
    'approval and history pages': Buffer.from(pages.join('\n')),
  };
  for (const [label, buf] of Object.entries(outputs)) {
    noCanary(buf, label);
    if (label !== 'approval and history pages') {
      assert.doesNotMatch(buf.toString('latin1'), /data:image|\/9j\/[A-Za-z0-9+/]{16}/, `screenshot in ${label}`);
    }
  }
  for (const [name, buf] of [['stdout', broker.stdout()], ['log', outputs.log]]) {
    assert.ok(!buf.toString('utf8').includes('/a/'), `a link showed up in ${name}`);
  }
  for (const c of [U, S]) assert.deepEqual(scanDirIndependent(broker.dataDir, c).findings, [], 'canary in the doorman’s files');
  const vault = fs.readFileSync(path.join(vaultDir(), 'vault.json'), 'utf8');
  assert.doesNotMatch(vault, /Holder|password|username/i, 'the vault stores nothing in the clear');
});
