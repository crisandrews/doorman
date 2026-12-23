// Sites the owner adds from the phone (newSites): the agent proposes a definition, the approval page says the site is
// new and shows its exact address, the owner confirms it explicitly and, if the sign-in ends well, the doorman saves
// it in its data directory. Refusals (registered id or origin, the doorman's own host, http, ports, IP addresses,
// local names, private addresses, Playwright engines in selectors, the daily cap), the pinned browser, the history,
// "Forget site" from the phone and from the API, and nothing of the canary in outputs or files.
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
  scanDirIndependent,
} from './harness.js';
import { clearCookies, listCookieNames } from '../src/cdp.js';
import { loadConfig, validateSite } from '../src/config.js';
import { Vault } from '../src/remember.js';
import {
  addressKind,
  originProblem,
  createSiteGuard,
  hostResolverRules,
  proposalDefinition,
  createNewSites,
  finishNewSite,
  LearnedSites,
  siteHash,
  DEFAULT_SELECTORS,
} from '../src/newsites.js';

// ---- Without the service ----------------------------------------------------------------------

const PUBLIC_SITE = {
  id: 'shop',
  name: 'Shop',
  origin: 'https://www.shop.example.com',
  allowedOrigins: ['https://static.shop.example.com'],
  selectors: { username: '#u', password: '#p', submit: '#s', success: '#ok' },
  sessionCookies: ['sid'],
};

test('new sites, origins: https on the default port and a public DNS name, never the doorman’s own host', () => {
  const own = { ownNames: ['mac.tail0000.ts.net'], ownHostPorts: ['127.0.0.1:8712', 'localhost:8712'] };
  assert.equal(originProblem('https://www.wikipedia.org', own), null);
  assert.equal(originProblem('https://xn--bcher-kva.ch', own), null, 'punycode is allowed (the page warns about it)');
  const refused = {
    'http://www.example.com': 'not_https',
    'https://www.example.com:8443': 'not_default_port',
    'https://127.0.0.1': 'ip_address',
    'https://10.0.0.1': 'ip_address',
    'https://[::1]': 'ip_address',
    'https://2130706433': 'ip_address', // 127.0.0.1 written as a number
    'https://0x7f.1': 'ip_address',
    'https://localhost': 'local_name',
    'https://app.localhost': 'local_name',
    'https://printer.local': 'local_name',
    'https://vault.internal': 'local_name',
    'https://router.home.arpa': 'local_name',
    'https://other-machine.tail0000.ts.net': 'local_name',
    'https://mac.tail0000.ts.net': 'own_host',
    'http://127.0.0.1:8712': 'own_host',
    'https://intranet': 'local_name',
    'https://fileserver': 'single_label',
    'https://www.example.com.': 'trailing_dot',
    'not a url': 'invalid',
  };
  for (const [o, why] of Object.entries(refused)) assert.equal(originProblem(o, own), why, o);
  // The test suite's exception: loopback (with http and any port), but never the doorman's own ports.
  const testMode = { ...own, allowLoopback: true };
  assert.equal(originProblem('http://127.0.0.1:5555', testMode), null);
  assert.equal(originProblem('http://localhost:5555', testMode), null);
  assert.equal(originProblem('http://127.0.0.1:8712', testMode), 'own_host');
  assert.equal(originProblem('http://www.example.com', testMode), 'not_https', 'outside loopback nothing is relaxed');
});

test('new sites, addresses: only public ones (IPv4 inside IPv6 judged as IPv4)', () => {
  const kinds = {
    '8.8.8.8': 'public',
    '93.184.215.14': 'public',
    '10.1.2.3': 'private',
    '172.20.0.1': 'private',
    '192.168.1.10': 'private',
    '100.101.102.103': 'shared', // Tailscale
    '127.0.0.1': 'loopback',
    '169.254.169.254': 'link_local',
    '0.0.0.0': 'unspecified',
    '224.0.0.1': 'multicast',
    '255.255.255.255': 'reserved',
    '::1': 'loopback',
    '::': 'unspecified',
    '::ffff:127.0.0.1': 'loopback',
    '::ffff:8.8.8.8': 'public',
    '64:ff9b::a00:1': 'private',
    '2002:c0a8:101::1': 'private', // 6to4 of 192.168.1.1
    'fd12:3456::1': 'private',
    'fe80::1%en0': 'link_local',
    'ff02::1': 'multicast',
    '2001:db8::1': 'documentation',
    '2606:4700:4700::1111': 'public',
    'nonsense': 'invalid',
  };
  for (const [ip, kind] of Object.entries(kinds)) assert.equal(addressKind(ip), kind, ip);
});

test('new sites, DNS: every host must resolve only to public addresses; the browser is pinned to them', async () => {
  const table = {
    'www.shop.example.com': [
      { address: '2606:4700:4700::1111', family: 6 },
      { address: '93.184.215.14', family: 4 },
    ],
    'static.shop.example.com': [{ address: '93.184.215.15', family: 4 }],
  };
  const lookup = async (host) => {
    if (host === 'slow.example.com') return new Promise(() => {});
    if (!table[host]) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
    return table[host];
  };
  const guard = createSiteGuard({ lookup, timeoutMs: 300 });
  const site = validateSite(PUBLIC_SITE);
  const pins = await guard.resolve(site);
  assert.deepEqual(pins, [
    { host: 'www.shop.example.com', address: '93.184.215.14', family: 4 },
    { host: 'static.shop.example.com', address: '93.184.215.15', family: 4 },
  ]);
  assert.equal(
    hostResolverRules(pins),
    'MAP www.shop.example.com 93.184.215.14, MAP static.shop.example.com 93.184.215.15, MAP * ~NOTFOUND',
    'each host only to the checked address, and no other name resolves',
  );
  assert.equal(hostResolverRules([{ host: 'v6.example.com', address: '2a03::1', family: 6 }, { host: '127.0.0.1', literal: true }]), 'MAP v6.example.com [2a03::1], EXCLUDE 127.0.0.1, MAP * ~NOTFOUND');
  const refusal = async (tbl, extraOrigins, reason) => {
    table['static.shop.example.com'] = tbl;
    await assert.rejects(guard.resolve(validateSite({ ...PUBLIC_SITE, allowedOrigins: extraOrigins })), (err) => {
      assert.equal(err.code, 'site_address_refused');
      assert.equal(err.httpStatus, 403);
      assert.equal(err.extra.reason, reason);
      return true;
    });
  };
  // A public name that also (or only) resolves to a private address: refused (DNS rebinding, internal services).
  await refusal([{ address: '93.184.215.15', family: 4 }, { address: '192.168.1.1', family: 4 }], ['https://static.shop.example.com'], 'private_address');
  await refusal([{ address: '::ffff:127.0.0.1', family: 6 }], ['https://static.shop.example.com'], 'private_address');
  await refusal([], ['https://static.shop.example.com'], 'unresolvable');
  await refusal(table['www.shop.example.com'], ['https://missing.example.com'], 'unresolvable');
  await refusal(table['www.shop.example.com'], ['https://slow.example.com'], 'unresolvable');
  // The test suite's exception resolves localhost to loopback and pins IPv4.
  const testGuard = createSiteGuard({ allowLoopback: true, lookup: async () => [{ address: '::1', family: 6 }, { address: '127.0.0.1', family: 4 }] });
  const local = validateSite({ ...PUBLIC_SITE, origin: 'http://localhost:5555', allowedOrigins: ['http://127.0.0.1:5556'] });
  assert.deepEqual(await testGuard.resolve(local), [
    { host: 'localhost', address: '127.0.0.1', family: 4 },
    { host: '127.0.0.1', literal: true },
  ]);
});

test('new sites, the proposal: same keys as a registered site, default field selectors, plain CSS and one-line name', () => {
  const bad = (raw, re) =>
    assert.throws(
      () => proposalDefinition(raw),
      (err) => err.code === 'bad_new_site' && err.httpStatus === 400 && re.test(err.extra.detail),
      JSON.stringify(raw).slice(0, 80),
    );
  bad(null, /object/);
  bad([], /object/);
  bad({ ...PUBLIC_SITE, script: 'alert(1)' }, /unknown key "script"/);
  bad({ ...PUBLIC_SITE, selectors: { ...PUBLIC_SITE.selectors, password: 'iframe >> internal:control=enter-frame >> input' } }, /selectors\.password: plain CSS/);
  bad({ ...PUBLIC_SITE, selectors: { ...PUBLIC_SITE.selectors, username: 'xpath=//input' } }, /selectors\.username: plain CSS/);
  bad({ ...PUBLIC_SITE, selectors: { ...PUBLIC_SITE.selectors, submit: 'text=Sign in' } }, /selectors\.submit: plain CSS/);
  bad({ ...PUBLIC_SITE, selectors: { ...PUBLIC_SITE.selectors, success: '#ok\n#other' } }, /selectors\.success: plain CSS/);
  bad({ ...PUBLIC_SITE, actions: { read: { path: '/x', extract: { v: 'xpath=//b' } } } }, /actions\.read\.extract\.v: plain CSS/);
  bad({ ...PUBLIC_SITE, name: 'Shop\u202Egnp.exe' }, /name/);
  bad({ ...PUBLIC_SITE, name: 'x'.repeat(61) }, /name/);
  bad({ ...PUBLIC_SITE, allowedOrigins: Array.from({ length: 9 }, (_, i) => `https://s${i}.example.com`) }, /at most 8/);
  // Comments ("_…") are dropped; the field selectors left out get the standard autocomplete attributes, and the code
  // selector only if there is a code button. Explicit selectors come first.
  const { username, password, ...rest } = PUBLIC_SITE.selectors;
  const d = proposalDefinition({ ...PUBLIC_SITE, _comment: 'checked by hand', selectors: rest });
  assert.equal(d._comment, undefined);
  assert.equal(d.selectors.username, DEFAULT_SELECTORS.username);
  assert.equal(d.selectors.password, DEFAULT_SELECTORS.password);
  assert.equal(d.selectors.otp, undefined);
  assert.equal(proposalDefinition({ ...PUBLIC_SITE, selectors: { ...PUBLIC_SITE.selectors, otpSubmit: '#go' } }).selectors.otp, DEFAULT_SELECTORS.otp);
  assert.equal(proposalDefinition({ ...PUBLIC_SITE, selectors: { ...PUBLIC_SITE.selectors, otp: '#code', otpSubmit: '#go' } }).selectors.otp, '#code');
  assert.equal(proposalDefinition(PUBLIC_SITE).selectors.username, '#u');
  assert.equal(validateSite(proposalDefinition({ ...PUBLIC_SITE, selectors: rest })).selectors.password, 'input[autocomplete~="current-password"]');
  // The same definition, whatever the key order, has the same hash; any change gives another one.
  const reordered = Object.fromEntries(Object.entries(PUBLIC_SITE).reverse());
  assert.equal(siteHash(validateSite(proposalDefinition(reordered))), siteHash(validateSite(proposalDefinition(PUBLIC_SITE))));
  assert.notEqual(siteHash(validateSite(proposalDefinition({ ...PUBLIC_SITE, landingPath: '/x' }))), siteHash(validateSite(proposalDefinition(PUBLIC_SITE))));
});

test('new sites, prepare: registered ids and origins keep priority; the schema is the configuration’s', () => {
  const dir = tmpRoot('unit-newsites');
  try {
    const cfg = { sites: new Map([['bank', validateSite({ ...PUBLIC_SITE, id: 'bank', origin: 'https://www.bank.example.com', allowedOrigins: [] })]]), newSites: { maxPerDay: 2 } };
    const ns = createNewSites({ cfg, dir, lookup: async () => [{ address: '8.8.8.8', family: 4 }] });
    const code = (fn) => {
      try {
        fn();
      } catch (err) {
        return [err.code, err.httpStatus, err.extra];
      }
      return null;
    };
    assert.deepEqual(code(() => ns.prepare({ ...PUBLIC_SITE, id: 'bank' })), ['site_registered', 409, { site: 'bank' }]);
    assert.deepEqual(code(() => ns.prepare({ ...PUBLIC_SITE, id: 'bank-2', origin: 'https://www.bank.example.com' })), ['origin_registered', 409, { site: 'bank' }]);
    assert.equal(code(() => ns.prepare({ ...PUBLIC_SITE, origin: 'https://www.shop.example.com/login' }))[0], 'bad_new_site');
    assert.equal(code(() => ns.prepare({ ...PUBLIC_SITE, sessionCookies: [] }))[0], 'bad_new_site');
    assert.equal(code(() => ns.prepare(PUBLIC_SITE, 'other-id'))[0], 'bad_new_site');
    assert.deepEqual(code(() => ns.prepare({ ...PUBLIC_SITE, origin: 'https://printer.local' })), ['site_address_refused', 403, { reason: 'local_name', host: 'printer.local' }]);
    const p = ns.prepare(PUBLIC_SITE, 'shop');
    assert.equal(p.known, false);
    assert.equal(p.site.source, 'proposed');
    assert.equal(p.proposal.changed, false);
    assert.equal(ns.leftToday(), 2);
  } finally {
    rm(dir);
  }
});

test('new sites, the learned list: saved 700/600, survives a restart, cap per 24 h, history, forget; registered sites win', () => {
  const dir = tmpRoot('unit-learned');
  try {
    let now = Date.parse('2026-12-01T10:00:00Z');
    const clock = () => now;
    const sitesDir = path.join(dir, 'sites');
    const vault = new Vault({ dir: path.join(dir, 'remembered') });
    const cfg = { sites: new Map(), newSites: { maxPerDay: 2 } };
    const ns = createNewSites({ cfg, dir: sitesDir, now: clock, lookup: async () => [{ address: '8.8.8.8', family: 4 }] });
    // A password remembered under that id earlier (a site that no longer exists): learning the new one forgets it.
    vault.commit('shop', vault.seal('shop', { username: 'someone', password: 'not-the-canary' }));
    const p = ns.prepare(PUBLIC_SITE);
    const req = { id: 'req_unit00learn1', site: p.site, proposal: p.proposal, deviceHash: 'a'.repeat(64) };
    ns.learned.noteProposal(p.site, { requestId: 'learn1' });
    assert.equal(ns.leftToday(), 1);
    const extra = { result: { delivered_cookies: ['sid'] } };
    finishNewSite(ns, vault, req, 'delivered', extra);
    assert.equal(extra.result.learned, true);
    assert.deepEqual(extra.result.delivered_cookies, ['sid']);
    assert.equal(vault.has('shop'), false, 'the old remembered password is forgotten');
    assert.equal(vault.deviceValid('a'.repeat(64)), true, 'the phone that approved can open the history');
    const learned = ns.learned.get('shop');
    assert.equal(learned.source, 'learned');
    assert.equal(learned.origin, 'https://www.shop.example.com');
    const mode = (f) => fs.statSync(f).mode & 0o777;
    assert.equal(mode(sitesDir), 0o700);
    assert.equal(mode(path.join(sitesDir, 'learned.json')), 0o600);
    // The same definition again: an ordinary request. Another one: a change that needs approval.
    assert.equal(ns.prepare(PUBLIC_SITE).known, true);
    const changed = ns.prepare({ ...PUBLIC_SITE, allowedOrigins: [] });
    assert.equal(changed.known, false);
    assert.equal(changed.proposal.changed, true);
    assert.equal(changed.proposal.previousOrigin, 'https://www.shop.example.com');
    ns.learned.noteProposal(changed.site, { requestId: 'chg001', changed: true });
    finishNewSite(ns, vault, { id: 'req_unit00chg001', site: changed.site, proposal: changed.proposal }, 'rejected', { error: { code: 'rejected_by_owner' } });
    assert.equal(ns.learned.get('shop').hash, learned.hash, 'rejected: the saved definition stays');
    // The cap: 2 per 24 h, rolling.
    assert.equal(ns.leftToday(), 0);
    now += 24 * 60 * 60 * 1000 + 1;
    assert.equal(ns.leftToday(), 2);
    // After a restart it is still there; a registered site with that id or origin wins.
    assert.ok(new LearnedSites({ dir: sitesDir }).get('shop'));
    assert.equal(new LearnedSites({ dir: sitesDir, configSites: new Map([['shop', validateSite(PUBLIC_SITE)]]) }).get('shop'), null);
    assert.equal(new LearnedSites({ dir: sitesDir, configSites: new Map([['other', validateSite({ ...PUBLIC_SITE, id: 'other' })]]) }).get('shop'), null);
    // History: who proposed what and how it ended (no secrets: ids, addresses, states).
    const types = ns.learned.history().map((e) => e.type);
    assert.deepEqual(types, ['not_learned', 'changed', 'learned', 'proposed']);
    const proposed = ns.learned.history().find((e) => e.type === 'proposed');
    assert.deepEqual([proposed.by, proposed.origin, proposed.others], ['agent', 'https://www.shop.example.com', ['https://static.shop.example.com']]);
    assert.equal(ns.learned.forget('shop', 'owner'), true);
    assert.equal(ns.learned.get('shop'), null);
    assert.equal(ns.learned.forget('shop', 'owner'), false);
    assert.equal(new LearnedSites({ dir: sitesDir }).get('shop'), null, 'forgotten on disk too');
    // A damaged file neither crashes nor is used.
    fs.writeFileSync(path.join(sitesDir, 'learned.json'), '{not json');
    assert.equal(new LearnedSites({ dir: sitesDir }).size(), 0);
  } finally {
    rm(dir);
  }
});

test('config: newSites is off by default and validated', () => {
  const dir = tmpRoot('unit-cfg-new');
  try {
    const load = (obj) => {
      const f = path.join(dir, `c${crypto.randomInt(1e9)}.json`);
      fs.writeFileSync(f, JSON.stringify(obj));
      return loadConfig(f);
    };
    assert.deepEqual(load({}).newSites, { enabled: false, maxPerDay: 5 });
    assert.equal(load({ newSites: { enabled: true, maxPerDay: 3 } }).newSites.maxPerDay, 3);
    assert.throws(() => load({ newSites: { enabled: 'yes' } }), /newSites\.enabled/);
    assert.throws(() => load({ newSites: { enabled: true, maxPerDay: 0 } }), /maxPerDay/);
    assert.throws(() => load({ newSites: { enabled: true, maxPerDay: 21 } }), /maxPerDay/);
  } finally {
    rm(dir);
  }
});

// ---- With the service (the fake site as the "new" site, on loopback: test mode) -----------------

let root, fake, fake2, lookalike, target, broker, api;
const token = crypto.randomBytes(32).toString('base64url');
const C = makeCanary();
const user = { rut: C.rut, password: C.password, name: 'New Site Holder', sms: false };
const MAX_PER_DAY = 7;
const apiResponses = [];
let ownerPhone = null;
const SELECTORS = { username: '#rut', password: '#password', submit: '#sign-in', success: '#welcome', error: '#error' };

before(async () => {
  root = tmpRoot('newsites');
  lookalike = await startLookalike();
  fake = await startFakeSite({ users: [user] });
  fake2 = await startFakeSite({ users: [user], lookalikeOrigin: lookalike.origin });
  target = await startTargetChrome(path.join(root, 'target-chrome'));
  const base = brokerConfig({ dataDir: path.join(root, 'doorman', 'data'), fake, target, remember: { enabled: true } });
  // One registered site (fake-bank, on 127.0.0.1); the "new" site is the same fake site at http://localhost:<port>.
  const config = { ...base, newSites: { enabled: true, maxPerDay: MAX_PER_DAY }, sites: base.sites.filter((s) => s.id === 'fake-bank') };
  broker = await startBroker({ dir: path.join(root, 'doorman'), config, token, extraEnv: { DOORMAN_TEST_ALLOW_LOOPBACK_SITES: '1' } });
  const raw = apiClient(broker, token);
  api = async (...args) => {
    const r = await raw(...args);
    apiResponses.push(JSON.stringify(r.json));
    return r;
  };
});

after(async () => {
  await broker?.stop();
  await target?.stop();
  await fake?.close();
  await fake2?.close();
  await lookalike?.close();
  rm(root);
});

const def = (over = {}) => ({
  _comment: 'proposed by the agent',
  id: 'fake-new',
  name: 'Fake Bank (proposed)',
  origin: fake.ssoOrigin, // http://localhost:<port>: another origin of the same fake site
  loginPath: '/login',
  landingPath: '/account',
  usernameKind: 'rut',
  selectors: SELECTORS,
  sessionCookies: ['fb_session'],
  ...over,
});
const propose = (d, extra = {}) => api('POST', '/v1/login_request', { new_site: d, ...extra });
const leftToday = async () => (await api('GET', '/v1/sites')).json.new_sites.left_today;
const learnedFile = () => path.join(broker.dataDir, 'sites', 'learned.json');

test('API: refuses a new site that reuses a registered id or origin, the doorman’s own host, http, ports, IPs and local names', async () => {
  const s = (await api('GET', '/v1/sites')).json;
  assert.deepEqual(s.new_sites, { enabled: true, per_day: MAX_PER_DAY, left_today: MAX_PER_DAY });
  const expect = async (d, status, error, extra = {}) => {
    const r = await propose(d);
    assert.equal(r.status, status, `${JSON.stringify(d).slice(0, 120)} → ${JSON.stringify(r.json)}`);
    assert.equal(r.json.error, error);
    for (const [k, v] of Object.entries(extra)) assert.equal(r.json[k], v, k);
  };
  await expect(def({ id: 'fake-bank' }), 409, 'site_registered');
  await expect(def({ id: 'another', origin: fake.origin }), 409, 'origin_registered', { site: 'fake-bank' });
  const approvalOrigin = new URL(broker.approval).origin;
  await expect(def({ origin: approvalOrigin }), 403, 'site_address_refused', { reason: 'own_host' });
  await expect(def({ origin: new URL(broker.api).origin }), 403, 'site_address_refused', { reason: 'own_host' });
  await expect(def({ origin: target.cdpUrl }), 403, 'site_address_refused', { reason: 'own_host' });
  await expect(def({ allowedOrigins: [approvalOrigin] }), 403, 'site_address_refused', { reason: 'own_host' });
  // http outside loopback is already refused by the configuration's own validator.
  await expect(def({ origin: 'http://www.example.com' }), 400, 'bad_new_site');
  await expect(def({ origin: 'https://www.example.com:8443' }), 403, 'site_address_refused', { reason: 'not_default_port' });
  await expect(def({ origin: 'https://10.0.0.8' }), 403, 'site_address_refused', { reason: 'ip_address' });
  await expect(def({ origin: 'https://nas.local' }), 403, 'site_address_refused', { reason: 'local_name' });
  await expect(def({ origin: 'https://vault.internal' }), 403, 'site_address_refused', { reason: 'local_name' });
  await expect(def({ origin: 'https://other.tail0000.ts.net' }), 403, 'site_address_refused', { reason: 'local_name' });
  await expect(def({ allowedOrigins: ['https://printer.lan'] }), 403, 'site_address_refused', { reason: 'local_name' });
  await expect(def({ unexpected: true }), 400, 'bad_new_site');
  await expect(def({ selectors: { ...SELECTORS, password: 'iframe >> internal:control=enter-frame >> #password' } }), 400, 'bad_new_site');
  await expect(def({ selectors: { ...SELECTORS, username: 'xpath=//input[1]' } }), 400, 'bad_new_site');
  await expect(def({ name: 'Fake\nBank' }), 400, 'bad_new_site');
  await expect(def({ sessionCookies: [] }), 400, 'bad_new_site');
  const mismatch = await api('POST', '/v1/login_request', { site: 'something-else', new_site: def() });
  assert.equal(mismatch.status, 400);
  assert.equal(mismatch.json.error, 'bad_new_site');
  assert.equal(await leftToday(), MAX_PER_DAY, 'refused proposals don’t count towards the cap');
  assert.equal(lookalike.received.length, 0);
  assert.ok(!fs.existsSync(learnedFile()), 'nothing was saved');
});

test('approval page of a new site: “New site”, its exact address, the other addresses, the preview and a required confirmation', async () => {
  const before = fake.stats.logins + fake.stats.failedLogins;
  const r = await propose(def({ allowedOrigins: [] }), { reason: 'Check the account' });
  assert.equal(r.status, 201, JSON.stringify(r.json));
  assert.equal(r.json.new_site, true);
  assert.equal(r.json.auto, false);
  assert.match(r.json.approval_url, /\/a\/[A-Za-z0-9_-]{40,}$/);
  const phone = httpPhone(r.json.approval_url);
  const g = await phone.open();
  assert.equal(g.status, 200);
  assert.match(g.text, /<p class="eyebrow flag">.*New site<\/p>/);
  assert.match(g.text, /<b>Test Agent<\/b> wants to sign in to a site that isn’t in your list:<\/p><h1 class="site addr">localhost<\/h1>/);
  assert.match(g.text, /Name given by Test Agent: Fake Bank \(proposed\)/);
  assert.ok(g.text.includes(`<p class="host-note">Exact address</p><p class="host-addr">${fake.ssoOrigin}</p>`), 'the exact origin');
  assert.match(g.text, /It will also connect to<\/p><p class="meta">No other address\.<\/p>/);
  assert.match(g.text, /Check the address letter by letter/);
  assert.match(g.text, /<img class="shot" alt="Preview of the sign-in page \(localhost\)" src="data:image\/jpeg;base64,/, 'the preview of its login page');
  assert.match(g.text, /<input id="confirm_new_site" name="confirm_new_site" type="checkbox" value="1" required>/);
  assert.ok(g.text.includes(`I checked it: localhost is the right site`));
  assert.doesNotMatch(g.text, /id="remember"/, 'no “Remember” for a site that isn’t in the list yet');
  assert.match(g.text, /<title>Approve sign-in · localhost<\/title>/);
  assert.doesNotMatch(g.text, /<script/i);
  // Without the confirmation: the form comes back, the link isn't spent and the site receives nothing.
  const p = await phone.request('POST', phone.path, { csrf: phone.csrfOf(g.text), username: user.rut, password: user.password });
  assert.equal(p.status, 422);
  assert.match(p.text, /Tick the box to confirm the address before approving\./);
  assert.equal(independentFind(p.text, C).length, 0, 'what was typed is not echoed');
  assert.equal((await api('GET', `/v1/requests/${r.json.request_id}`)).json.state, 'pending');
  assert.equal(fake.stats.logins + fake.stats.failedLogins, before, 'nothing reached the site');
  await api('POST', `/v1/requests/${r.json.request_id}/cancel`);
});

test('a new site that signs in well is added: the session arrives, the next requests use its id', async () => {
  await clearCookies(target.cdpUrl);
  const r = await propose(def());
  assert.equal(r.status, 201, JSON.stringify(r.json));
  const phone = httpPhone(r.json.approval_url);
  const res = await phone.approve({ username: user.rut, password: user.password, extra: { confirm_new_site: '1' } });
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', JSON.stringify(st.error));
  assert.equal(st.new_site, true);
  assert.equal(st.result.learned, true);
  assert.deepEqual(st.result.delivered_cookies, ['fb_session']);
  assert.match(res.final.text, /<h1 class="result-title">Done<\/h1>/);
  assert.match(res.final.text, /<b>Added to your sites\.<\/b> Next time Test Agent asks for it by its id, “fake-new”/);
  assert.match(res.final.text, /href="\/history">See or forget your sites</);
  const cookies = await listCookieNames(target.cdpUrl);
  assert.deepEqual(cookies.map((c) => `${c.name}@${c.domain}`), ['fb_session@localhost'], 'only the listed session cookie, from that host');
  // The phone that approved gets the history cookie.
  assert.match(res.post.setCookie.join('\n'), /doorman_owner=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\//);
  ownerPhone = phone;
  // Saved in the doorman's data directory (never the configuration), 700/600.
  const saved = JSON.parse(fs.readFileSync(learnedFile(), 'utf8'));
  assert.deepEqual(Object.keys(saved.sites), ['fake-new']);
  assert.equal(saved.sites['fake-new'].def.origin, fake.ssoOrigin);
  assert.equal(saved.sites['fake-new'].def._comment, undefined);
  assert.equal(fs.statSync(learnedFile()).mode & 0o777, 0o600);
  const listed = (await api('GET', '/v1/sites')).json.sites.find((s) => s.id === 'fake-new');
  assert.deepEqual(listed, { id: 'fake-new', name: 'Fake Bank (proposed)', origin: fake.ssoOrigin, actions: [], remembered: false, learned: true });
  // From now on: by id, an ordinary approval (with "Remember"), without the new-site notice.
  const again = await api('POST', '/v1/login_request', { site: 'fake-new' });
  assert.equal(again.status, 201);
  assert.equal(again.json.new_site, false);
  const g = await httpPhone(again.json.approval_url).open();
  assert.doesNotMatch(g.text, /New site/);
  assert.match(g.text, /<h1 class="site">Fake Bank \(proposed\)<\/h1>/);
  assert.match(g.text, /id="remember"/, '“Remember” once the site is in the list');
  await api('POST', `/v1/requests/${again.json.request_id}/cancel`);
  // The same definition proposed again: an ordinary request too.
  const same = await propose(def());
  assert.equal(same.status, 201);
  assert.equal(same.json.new_site, false);
  await api('POST', `/v1/requests/${same.json.request_id}/cancel`);
});

test('a changed definition needs approval again; rejected, the saved one stays', async () => {
  const before = fs.readFileSync(learnedFile(), 'utf8');
  const r = await propose(def({ landingPath: '/' }));
  assert.equal(r.status, 201);
  assert.equal(r.json.new_site, true);
  const phone = httpPhone(r.json.approval_url);
  const g = await phone.open();
  assert.match(g.text, /This site is already in your list, but Test Agent changed how it is defined/);
  const rej = await phone.request('POST', `${phone.path}/reject`, { csrf: phone.csrfOf(g.text) });
  assert.equal(rej.status, 200);
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'rejected');
  const saved = JSON.parse(fs.readFileSync(learnedFile(), 'utf8'));
  assert.deepEqual(saved.sites, JSON.parse(before).sites, 'the definition approved before is unchanged');
  // Who proposed what and how each one ended: shown (cancelled), added, changed (rejected).
  assert.deepEqual(
    saved.history.map((e) => e.type),
    ['proposed', 'not_learned', 'proposed', 'learned', 'changed', 'not_learned'],
  );
});

test('the pinned browser: a new site that redirects to another host reaches nothing there (not even a GET)', async () => {
  const r = await propose(def({ id: 'fake-redirects', origin: fake2.origin, loginPath: '/login-redirect' }));
  assert.equal(r.status, 201, JSON.stringify(r.json));
  const g = await httpPhone(r.json.approval_url).open();
  assert.doesNotMatch(g.text, /<img class="shot"/, 'no screenshot of anything else');
  assert.match(g.text, /<p class="(alert|meta)">The (site redirected to an address that isn’t registered|doorman couldn’t open the site)/);
  await api('POST', `/v1/requests/${r.json.request_id}/cancel`);
  assert.deepEqual(lookalike.received, [], 'the other host received no request at all');
});

test('history: the added site, who proposed what, and “Forget site” from the phone', async () => {
  const h = await ownerPhone.request('GET', '/history');
  assert.equal(h.status, 200);
  assert.match(h.text, /<h1>Sites you added<\/h1>/);
  assert.match(h.text, /<p class="site">Fake Bank \(proposed\)<\/p>/);
  assert.ok(h.text.includes(`Test Agent proposed ${fake.ssoOrigin}`));
  assert.match(h.text, /You approved it and it was added to your sites/);
  assert.match(h.text, /Test Agent proposed changes to/);
  assert.match(h.text, /Not added: Rejected/);
  // Without the phone's cookie nothing is forgotten.
  const stranger = httpPhone(broker.approval + '/history');
  assert.equal((await stranger.request('POST', '/history/forget-site', { csrf: ownerPhone.csrfOf(h.text), site: 'fake-new' })).status, 403);
  const f = await ownerPhone.request('POST', '/history/forget-site', { csrf: ownerPhone.csrfOf(h.text), site: 'fake-new' });
  assert.equal(f.status, 303);
  assert.equal(f.headers.get('location'), '/history?site_forgotten=1');
  const after2 = await ownerPhone.request('GET', '/history?site_forgotten=1');
  assert.match(after2.text, /Done: the site is no longer in your list\./);
  assert.match(after2.text, /You removed it from your sites/);
  assert.ok(!(await api('GET', '/v1/sites')).json.sites.some((s) => s.id === 'fake-new'));
  const r = await api('POST', '/v1/login_request', { site: 'fake-new' });
  assert.equal(r.status, 404);
  assert.equal(r.json.error, 'site_not_registered');
});

test('API: forget_site forgets an added site (and its password); registered ones only from the configuration', async () => {
  // Add it again (a new proposal, the owner approves) and forget it from the API.
  await clearCookies(target.cdpUrl);
  const r = await propose(def());
  assert.equal(r.status, 201);
  const res = await httpPhone(r.json.approval_url).approve({ username: user.rut, password: user.password, extra: { confirm_new_site: '1' } });
  assert.match(res.final.text, /Added to your sites/);
  assert.equal((await waitTerminal(api, r.json.request_id)).result.learned, true);
  assert.deepEqual((await api('POST', '/v1/sites/fake-new/forget_site')).json, { site: 'fake-new', forgotten: true, password_forgotten: false });
  assert.equal((await api('POST', '/v1/sites/fake-new/forget_site')).status, 404);
  const reg = await api('POST', '/v1/sites/fake-bank/forget_site');
  assert.equal(reg.status, 409);
  assert.equal(reg.json.error, 'site_registered');
  assert.ok((await api('GET', '/v1/sites')).json.sites.some((s) => s.id === 'fake-bank'));
});

test(`the daily cap: ${MAX_PER_DAY} new-site requests in 24 h, then 429 (known sites are not affected)`, async () => {
  let left = await leftToday();
  assert.ok(left >= 1 && left < MAX_PER_DAY, `left: ${left}`);
  while (left > 0) {
    const r = await propose(def({ id: `fake-cap-${left}` }));
    assert.equal(r.status, 201, JSON.stringify(r.json));
    await api('POST', `/v1/requests/${r.json.request_id}/cancel`);
    left = await leftToday();
  }
  const r = await propose(def({ id: 'fake-cap-last' }));
  assert.equal(r.status, 429);
  assert.equal(r.json.error, 'new_site_daily_limit');
  const known = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  assert.equal(known.status, 201);
  await api('POST', `/v1/requests/${known.json.request_id}/cancel`);
});

test('the canary is in none of the doorman’s outputs, responses or files; the added-sites file has no secrets', async () => {
  await new Promise((x) => setTimeout(x, 300));
  for (const [label, data] of [
    ['stdout', broker.stdout()],
    ['stderr', broker.stderr()],
    ['API', apiResponses.join('\n')],
  ]) {
    assert.deepEqual(independentFind(data, C), [], `canary in ${label}`);
  }
  const scan = scanDirIndependent(broker.dataDir, C);
  assert.deepEqual(scan.findings, [], 'canary in the doorman’s files');
  assert.deepEqual(scan.images, [], 'no screenshots on disk');
  const lines = broker.logLines();
  assert.ok(lines.some((l) => l.event === 'new_sites_test_loopback'), 'test mode is announced in the log');
  const proposed = lines.filter((l) => l.event === 'new_site_proposed');
  assert.ok(proposed.length >= 3);
  assert.ok(proposed.every((l) => typeof l.origin === 'string' && l.request_id), 'who proposed what: the origin and the request');
  assert.ok(lines.some((l) => l.event === 'new_site_learned' && l.site === 'fake-new'));
});
