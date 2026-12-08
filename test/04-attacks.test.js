// Attacks: a lookalike page (a redirect, or a form that posts to another origin), a script that tries to exfiltrate
// the password, and sites that expose the password/RUT after sign-in (DOM, URL, storage, cookie, canvas). In every
// case the target Chrome must receive NOTHING.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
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
  LEAK_VARIANTS,
} from './harness.js';
import { clearCookies, listCookieNames } from '../src/cdp.js';

let root, fake, lookalike, target, broker, api;
const token = crypto.randomBytes(32).toString('base64url');
const C = makeCanary();

before(async () => {
  root = tmpRoot('attacks');
  lookalike = await startLookalike();
  fake = await startFakeSite({ users: [{ rut: C.rut, password: C.password, name: 'Holder C', sms: false }], lookalikeOrigin: lookalike.origin });
  target = await startTargetChrome(path.join(root, 'target-chrome'));
  broker = await startBroker({
    dir: path.join(root, 'doorman'),
    config: brokerConfig({ dataDir: path.join(root, 'doorman', 'data'), fake, target }),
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

async function runSite(site) {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site });
  assert.equal(r.status, 201, `login_request ${site}`);
  const { final } = await httpPhone(r.json.approval_url).approve({ username: C.rut, password: C.password });
  const st = await waitTerminal(api, r.json.request_id);
  const cookies = (await listCookieNames(target.cdpUrl)).filter((c) => ['127.0.0.1', 'localhost'].includes(c.domain));
  return { st, final, cookies };
}

function lookalikeGotNothingSensitive() {
  const posts = lookalike.received.filter((x) => x.method !== 'GET');
  assert.deepEqual(posts.map((x) => x.method), [], 'the lookalike site must receive no submissions');
  for (const x of lookalike.received) assert.deepEqual(independentFind(`${x.url}\n${x.body}`, C), [], 'the canary reached the lookalike site');
}

test('lookalike page via a redirect: the doorman doesn’t type the credentials outside the registered origin', async () => {
  const before = fake.stats.logins;
  const { st, final, cookies } = await runSite('bank-redirects');
  assert.equal(st.state, 'failed');
  assert.equal(st.error.code, 'origin_mismatch');
  assert.match(final.text, /Sign-in failed/);
  assert.deepEqual(cookies, []);
  assert.equal(fake.stats.logins, before);
  lookalikeGotNothingSensitive();
});

test('a site form that posts to another origin: refused before typing', async () => {
  const { st, cookies } = await runSite('bank-external-action');
  assert.equal(st.state, 'failed');
  assert.equal(st.error.code, 'form_action_mismatch');
  assert.deepEqual(cookies, []);
  lookalikeGotNothingSensitive();
});

test('a script that tries to exfiltrate the password (beacon, fetch, image, WebSocket): blocked, and the session is not handed over', async () => {
  const n = lookalike.received.length;
  const { st, cookies } = await runSite('bank-exfil');
  assert.equal(st.state, 'blocked');
  assert.ok(st.error.findings.some((f) => f.where === 'exfil_attempt' && f.secret === 'password'), 'must flag the exfiltration attempt');
  assert.deepEqual(cookies, [], 'no handoff when the page tried to exfiltrate');
  assert.equal(lookalike.received.length, n, 'no request reached the other origin');
});

const EXPECTED_WHERE = {
  dom: 'dom',
  url: 'url',
  localstorage: 'localStorage',
  sessionstorage: 'sessionStorage',
  cookie: 'cookies',
  canvas: 'screenshot',
};

for (const variant of LEAK_VARIANTS) {
  test(`site with a "${variant}" leak: the doorman detects it and does NOT hand over the session`, async () => {
    const { st, final, cookies } = await runSite(`leak-${variant}`);
    assert.equal(st.state, 'blocked', `state ${st.state}`);
    assert.equal(st.error.code, 'leak_detected');
    const wheres = new Set(st.error.findings.map((f) => f.where));
    assert.ok(wheres.has(EXPECTED_WHERE[variant]), `should have been detected in ${EXPECTED_WHERE[variant]}; detected in ${[...wheres].join(',')}`);
    assert.match(final.text, /Blocked/);
    assert.deepEqual(cookies, [], 'the target Chrome receives no cookies');
    assert.deepEqual(independentFind(JSON.stringify(st), C), [], 'the report does not repeat the secret');
  });
}

test('after all the attacks: nothing of the canary in the doorman’s output or logs', async () => {
  assert.deepEqual(independentFind(broker.stdout(), C), []);
  assert.deepEqual(independentFind(broker.stderr(), C), []);
  const suppressed = broker.logLines().filter((l) => l.event === 'log_suppressed');
  assert.deepEqual(suppressed, [], 'no log line had to be suppressed');
});
