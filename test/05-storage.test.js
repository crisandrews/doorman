// Handing over a session kept in localStorage (SPA with a token): the doorman reads only the registered keys of the
// exact origin, writes them over CDP into the target Chrome, and the value never shows up in the doorman's logs,
// outputs, responses or files.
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
  launchPhoneBrowser,
  browserPhoneApprove,
  inspectTarget,
  independentFind,
} from './harness.js';
import { validateSite } from '../src/config.js';

let root, fake, target, broker, api, phoneBrowser;
const token = crypto.randomBytes(32).toString('base64url');
const U = makeCanary();
const apiResponses = [];
const approvalResponses = [];

before(async () => {
  root = tmpRoot('storage');
  fake = await startFakeSite({ users: [{ rut: U.rut, password: U.password, name: 'SPA Holder', sms: false }] });
  target = await startTargetChrome(path.join(root, 'target-chrome'));
  broker = await startBroker({
    dir: path.join(root, 'doorman'),
    config: brokerConfig({ dataDir: path.join(root, 'doorman', 'data'), fake, target }),
    token,
  });
  const raw = apiClient(broker, token);
  api = async (...args) => {
    const r = await raw(...args);
    apiResponses.push(JSON.stringify(r.json));
    return r;
  };
  phoneBrowser = await launchPhoneBrowser();
});

after(async () => {
  await phoneBrowser?.close().catch(() => {});
  await broker?.stop();
  await target?.stop();
  await fake?.close();
  rm(root);
});

test('config: sessionLocalStorage only with valid keys and from an allowed origin', () => {
  const base = {
    id: 'spa',
    origin: 'https://app.example.com',
    allowedOrigins: ['https://login.example.com'],
    selectors: { username: '#u', password: '#p', submit: '#s' },
  };
  const ok = validateSite({ ...base, sessionLocalStorage: { keys: ['tok'] } });
  assert.equal(ok.sessionLocalStorage.origin, 'https://app.example.com');
  assert.equal(ok.selectors.success, null, 'with sessionLocalStorage the success selector is optional');
  assert.doesNotThrow(() => validateSite({ ...base, sessionLocalStorage: { origin: 'https://login.example.com', keys: ['tok'] } }));
  assert.throws(() => validateSite({ ...base, sessionLocalStorage: { origin: 'https://other.example.com', keys: ['tok'] } }), /allowedOrigins/);
  assert.throws(() => validateSite({ ...base, sessionLocalStorage: { keys: [] } }), /keys/);
  assert.throws(() => validateSite({ ...base, sessionLocalStorage: { keys: ['with space'] } }), /invalid localStorage key/);
  assert.throws(() => validateSite({ ...base, selectors: { ...base.selectors, success: '#ok' } }), /sessionCookies/, 'without cookies or storage there is nothing to hand over');
  assert.throws(() => validateSite({ ...base, sessionCookies: ['sid'] }), /success/, 'cookies alone still require a success selector');
});

test('session in localStorage: it reaches the target Chrome and the app signs in; the token is left nowhere', async () => {
  const r = await api('POST', '/v1/login_request', { site: 'bank-spa' });
  assert.equal(r.status, 201);
  const res = await browserPhoneApprove(phoneBrowser, r.json.approval_url, { username: U.rut, password: U.password, getSms: () => null });
  approvalResponses.push(...res.responses);
  assert.equal(res.finalText, 'Done');
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', JSON.stringify(st.error || {}));
  assert.deepEqual(st.result.delivered_cookies, []);
  assert.deepEqual(st.result.delivered_storage, ['fb_token']);
  assert.equal(fake.stats.spaTokens.length, 1, 'a single sign-in on the site');
  const issued = fake.stats.spaTokens[0];

  // The app in the target Chrome uses the handed-over token (no session cookie) and signs in.
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  await new Promise((s) => setTimeout(s, 500));
  const again = await inspectTarget(target.cdpUrl, st.result.landing_url);
  const text = view.dom.text + '\n' + again.dom.text;
  assert.match(text, /Hello, SPA Holder/, 'the target’s app did not recognize the session');
  assert.ok(!view.cookies.some((c) => c.name === 'fb_session'), 'there is no session cookie in this variant');
  assert.ok(view.dom.ls.some(([k]) => k === 'fb_token'), 'the key landed in the origin’s localStorage');
  // Only the registered key was handed over (no other keys from that origin or others).
  assert.deepEqual(view.dom.ls.map(([k]) => k).filter((k) => k !== 'fb_token'), []);
  // The canary did not reach the target either.
  for (const blob of [view.dom.html, view.dom.text, JSON.stringify(view.dom.ls), JSON.stringify(view.cookies)]) {
    assert.deepEqual(independentFind(blob, U), [], 'canary in the target');
  }

  // The token's value doesn't show up in the doorman's outputs, logs, responses or files.
  const needle = Buffer.from(issued);
  assert.ok(!broker.stdout().includes(needle), 'token in the doorman’s stdout');
  assert.ok(!broker.stderr().includes(needle), 'token in the doorman’s stderr');
  assert.ok(!apiResponses.join('\n').includes(issued), 'token in API responses');
  assert.ok(!approvalResponses.join('\n').includes(issued), 'token in the approval page');
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) assert.ok(!fs.readFileSync(p).includes(needle), `token in ${path.relative(broker.dataDir, p)}`);
    }
  };
  walk(broker.dataDir);
  const log = fs.readFileSync(path.join(broker.dataDir, 'logs', 'doorman.log'), 'utf8');
  assert.match(log, /"storage":\["fb_token"\]/, 'the log records only the key’s name');
});
