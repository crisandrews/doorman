// Full flow with a real browser on the "phone": sign-in with and without SMS, cookie handoff over CDP to the target
// Chrome, plan B, and a search for the canary in EVERYTHING the agent or the disk can see.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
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
  launchPhoneBrowser,
  browserPhoneApprove,
  inspectTarget,
  independentFind,
  scanDirIndependent,
} from './harness.js';
import { clearCookies, listCookieNames } from '../src/cdp.js';
import { ocrPng } from '../src/ocr.js';
import { buildSecrets, scanOcr, scanText } from '../src/leakscan.js';

let root, fake, lookalike, target, broker, api, phoneBrowser;
const token = crypto.randomBytes(32).toString('base64url');
const A = makeCanary(); // user with an SMS step
const B = makeCanary(); // user without SMS
const C = makeCanary(); // user whose sign-in never finishes
const smsCodes = [];
const approvalResponses = [];
const apiResponses = [];

const takeSms = (rut) => () => {
  const c = fake.takeSms(rut);
  if (c) smsCodes.push(c);
  return c;
};
const noCanary = (data, label) => {
  for (const c of [A, B, C]) assert.deepEqual(independentFind(data, c), [], `canary in ${label}`);
};

before(async () => {
  root = tmpRoot('e2e');
  lookalike = await startLookalike();
  fake = await startFakeSite({
    users: [
      { rut: A.rut, password: A.password, name: 'Holder A', sms: true },
      { rut: B.rut, password: B.password, name: 'Holder B', sms: false },
      { rut: C.rut, password: C.password, name: 'Holder C', sms: false, hangs: true },
    ],
    lookalikeOrigin: lookalike.origin,
  });
  target = await startTargetChrome(path.join(root, 'target-chrome'));
  broker = await startBroker({
    dir: path.join(root, 'doorman'),
    config: brokerConfig({ dataDir: path.join(root, 'doorman', 'data'), fake, target, keepProfile: true }),
    token,
    // Even if someone turns on Playwright's debug log, the doorman clears it at startup.
    extraEnv: { DEBUG: 'pw:*', DEBUG_FILE: path.join(root, 'pw-debug.log') },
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
  await lookalike?.close();
  rm(root);
});

function brokerChromeProcesses() {
  const out = execFileSync('ps', ['-axww', '-o', 'pid=,command='], { encoding: 'utf8' });
  const marker = path.join(broker.dataDir, 'tmp');
  return out
    .split('\n')
    .filter((l) => l.includes(marker) && /Google Chrome/.test(l))
    .map((l) => ({ pid: Number(l.trim().split(/\s+/)[0]), cmd: l }));
}

test('sign-in with an SMS step: the owner approves on the phone and the session reaches the target Chrome', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  assert.equal(r.status, 201);
  let chromeCheck = null;
  const res = await browserPhoneApprove(phoneBrowser, r.json.approval_url, {
    username: A.rut,
    password: A.password,
    getSms: takeSms(A.rut),
    // While it waits for the code, the doorman's Chrome is alive: check that it exposes no port.
    onOtpPage: async () => {
      const procs = brokerChromeProcesses();
      const browserProc = procs.find((p) => p.cmd.includes('--remote-debugging-pipe'));
      let listening = '';
      try {
        listening = execFileSync('lsof', ['-nP', '-a', '-p', procs.map((p) => p.pid).join(','), '-iTCP', '-sTCP:LISTEN'], { encoding: 'utf8' });
      } catch {
        listening = ''; // lsof exits with 1 when nothing is listening
      }
      chromeCheck = { count: procs.length, pipe: Boolean(browserProc), port: procs.some((p) => /--remote-debugging-port/.test(p.cmd)), listening };
    },
  });
  approvalResponses.push(...res.responses);
  assert.equal(res.attrs.username, 'username');
  assert.equal(res.attrs.password, 'current-password');
  assert.equal(res.attrs.passwordType, 'password');
  assert.equal(res.otpAttrs?.autocomplete, 'one-time-code', 'the SMS step must offer autocomplete=one-time-code');
  const otpPage = res.responses.find((t) => /id="otp"/.test(t));
  assert.match(otpPage, /alt="The site before anything was typed[^"]*" src="data:image\/jpeg;base64,/, 'the code page shows the screenshot of the sign-in page');
  assert.equal(res.finalText, 'Done');
  // While it works, the phone sees the steps (without mistaking them for a result); at the end, all of them done and
  // the screenshot of the site before typing, checked by OCR. No canary in that screenshot.
  const progress = res.responses.filter((t) => /http-equiv="refresh"/.test(t));
  assert.ok(progress.some((t) => /<ol class="steps">/.test(t)), 'there were progress pages with steps');
  assert.ok(progress.every((t) => !/class="(ok|bad)"/.test(t)), 'progress does not use the result classes');
  const finalPage = res.responses.filter((t) => /<section class="card hero tone-ok">.*<h1 class="result-title">Done<\/h1>/.test(t)).at(-1);
  assert.equal((finalPage.match(/<li class="done">/g) || []).length, 5, 'all 5 steps done');
  const shots = [...finalPage.matchAll(/src="data:image\/jpeg;base64,([A-Za-z0-9+/=]+)"/g)];
  assert.equal(shots.length, 1, 'one screenshot: the site before typing');
  const shotText = await ocrPng(Buffer.from(shots[0][1], 'base64'));
  assert.match(shotText, /Fake Bank|Sign in/, 'the screenshot is the site’s sign-in page');
  noCanary(shotText, 'OCR of the approval page screenshot');
  assert.ok(chromeCheck && chromeCheck.count > 0, 'the doorman’s Chrome was not found');
  assert.ok(chromeCheck.pipe, 'the doorman’s Chrome must be driven over a pipe');
  assert.equal(chromeCheck.port, false, 'the doorman’s Chrome must not have --remote-debugging-port');
  assert.equal(chromeCheck.listening.trim(), '', 'the doorman’s Chrome must not listen on TCP');

  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered');
  assert.doesNotMatch(JSON.stringify(st), /data:image|jpeg|shots/i, 'the agent API carries no screenshots');
  assert.deepEqual(st.result.delivered_cookies, ['fb_session']);
  assert.equal(fake.stats.otpOk, 1);

  // The agent opens the protected page in ITS Chrome: it is already signed in.
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  assert.equal(new URL(view.finalUrl).pathname, '/account');
  assert.ok(/Hello, Holder A/.test(view.dom.text), 'the agent must see the protected page');
  const siteCookies = view.cookies.filter((c) => c.domain === '127.0.0.1');
  assert.deepEqual(siteCookies.map((c) => c.name), ['fb_session'], 'only the session cookie (no pre-auth, device, csrf or analytics)');
  assert.equal(siteCookies[0].httpOnly, true, 'the cookie keeps HttpOnly');

  const secrets = buildSecrets({ username: A.rut, password: A.password, usernameKind: 'rut' });
  const surfaces = {
    'DOM (HTML)': view.dom.html,
    'DOM (text)': view.dom.text,
    'input values': view.dom.values.join('\n'),
    localStorage: JSON.stringify(view.dom.ls),
    sessionStorage: JSON.stringify(view.dom.ss),
    URL: [view.finalUrl, ...view.urls].join('\n'),
    'window.name/title': `${view.dom.name}\n${view.dom.title}`,
    cookies: view.cookies.map((c) => `${c.name}=${c.value}`).join('\n'),
  };
  for (const [label, text] of Object.entries(surfaces)) {
    noCanary(text, `${label} of the target Chrome`);
    assert.deepEqual(scanText(text, secrets, label), [], `the doorman's detector found the canary in ${label}`);
  }
  // Screenshot of the target → OCR: the page is read, but not the canary.
  const ocr = await ocrPng(view.png);
  assert.ok(/Holder A/.test(ocr), 'the OCR must read the page (a check that it works)');
  assert.deepEqual(scanOcr(ocr, secrets), [], 'canary in the screenshot of the target Chrome');
  noCanary(ocr, 'OCR text of the screenshot');
});

test('positive control: the OCR DOES detect the canary when it is on screen', async () => {
  const ctx = await phoneBrowser.newContext();
  try {
    const page = await ctx.newPage();
    const b64 = Buffer.from(A.password).toString('base64');
    await page.setContent(`<canvas id="c" width="1100" height="90"></canvas><script>
      const s = new TextDecoder().decode(Uint8Array.from(atob('${b64}'), c => c.charCodeAt(0)));
      const x = document.getElementById('c').getContext('2d'); x.font = '36px Menlo, monospace'; x.fillText(s, 10, 60);</script>`);
    const ocr = await ocrPng(await page.screenshot({ type: 'png' }));
    const secrets = buildSecrets({ username: A.rut, password: A.password, usernameKind: 'rut' });
    assert.ok(scanOcr(ocr, secrets).some((f) => f.secret === 'password'), 'the OCR did not detect the drawn canary');
  } finally {
    await ctx.close();
  }
});

test('sign-in without an SMS step (user B)', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  const res = await browserPhoneApprove(phoneBrowser, r.json.approval_url, { username: B.rut, password: B.password, getSms: () => null });
  approvalResponses.push(...res.responses);
  assert.equal(res.otpAttrs, null, 'it should not have asked for an SMS code');
  assert.equal(res.finalText, 'Done');
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered');
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  assert.ok(/Hello, Holder B/.test(view.dom.text), 'the agent must see the protected page');
  noCanary(view.dom.html + view.dom.text + view.finalUrl, 'target Chrome (user B)');
});

test('wrong password: the site rejects it and nothing is handed over', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  const phone = httpPhone(r.json.approval_url);
  const { final } = await phone.approve({ username: B.rut, password: B.password + 'x' });
  approvalResponses.push(...phone.bodies);
  assert.match(final.text, /Sign-in failed/);
  assert.match(final.text, /The site rejected the RUT or the password\./);
  assert.match(final.text, /<li class="failed"><span class="icon" aria-hidden="true"><svg[^>]*>.*?<\/svg><\/span><span class="text"><span class="vh">Failed: <\/span>Signing in with your details<\/span><\/li>/);
  // Where it stopped: the sign-in page again, with the site's error and the fields empty.
  const failure = /alt="Where it stopped[^"]*" src="data:image\/jpeg;base64,([A-Za-z0-9+/=]+)"/.exec(final.text);
  assert.ok(failure, 'shows the screenshot of where it stopped');
  const failureText = await ocrPng(Buffer.from(failure[1], 'base64'));
  assert.match(failureText, /incorrect/i, 'the screenshot shows the site’s error');
  noCanary(failureText, 'OCR of the failure screenshot');
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'failed');
  assert.equal(st.error.code, 'login_rejected');
  assert.deepEqual((await listCookieNames(target.cdpUrl)).filter((c) => c.domain === '127.0.0.1'), []);
});

test('a sign-in that never finishes: it fails with login_timeout and leaves diagnostics without secrets', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'fake-bank' });
  const phone = httpPhone(r.json.approval_url);
  const { final } = await phone.approve({ username: C.rut, password: C.password });
  approvalResponses.push(...phone.bodies);
  assert.match(final.text, /Sign-in failed/);
  assert.match(final.text, /The site showed neither an open session nor an error in time/);
  assert.match(final.text, /<li class="failed"><span class="icon" aria-hidden="true"><svg[^>]*>.*?<\/svg><\/span><span class="text"><span class="vh">Failed: <\/span>Signing in with your details<\/span><\/li>/);
  // Where it stopped, the RUT is visible (#echo): that screenshot is not shown and the page says why. The sign-in one is.
  assert.match(final.text, /Where it stopped<\/p><p class=\"meta\">Not shown: your password or username was visible in the image\./);
  assert.equal((final.text.match(/data:image\/jpeg/g) || []).length, 1, 'only the screenshot of the sign-in page');
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'failed');
  assert.equal(st.error.code, 'login_timeout');
  const d = st.error.diag;
  assert.ok(d && !d.redacted, 'there must be diagnostics');
  assert.ok(d.url.endsWith('/login'), `the final URL without its query: ${d.url}`);
  assert.equal(d.title, 'Processing');
  assert.equal(d.visible.password, false);
  assert.ok(d.inputs.some((x) => x.includes('#echo')), 'lists the visible fields by id');
  noCanary(JSON.stringify(st), 'diagnostics in the API');
  assert.deepEqual((await listCookieNames(target.cdpUrl)).filter((c) => c.domain === '127.0.0.1'), []);
});

// Real-world case: the button of an Auth0 page is wired up on window.onload and the doorman used to click before
// that, so nothing happened (no error, no navigation) and it ended in login_timeout.
test('a page that enables its button once loaded (like Auth0): the doorman waits and signs in', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'bank-slow-load' });
  await httpPhone(r.json.approval_url).approve({ username: B.rut, password: B.password });
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', `state ${st.state}: ${JSON.stringify(st.error)}`);
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  assert.ok(/Hello, Holder B/.test(view.dom.text), 'the agent must see the protected page');
  noCanary(view.dom.html + view.dom.text + view.finalUrl, 'target Chrome (slow load)');
});

// Real-world case: Auth0 accepted the sign-in and the app moved on to /go/, but the app keeps no session of its own
// (no cookie, no localStorage): the session is the Auth0 cookie, on another host. The doorman recognizes the sign-in
// by the path and hands over that cookie; with it the app signs itself back in.
test('sign-in on another host (like Auth0): recognized by the path, and that host’s cookie is handed over', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'bank-sso' });
  await httpPhone(r.json.approval_url).approve({ username: B.rut, password: B.password });
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', `state ${st.state}: ${JSON.stringify(st.error)}`);
  const names = (await listCookieNames(target.cdpUrl)).map((c) => `${c.name}@${c.domain}`);
  assert.ok(names.includes('sso_session@localhost'), `the "Auth0" cookie must arrive: ${names}`);
  assert.ok(!names.some((n) => /^fb_/.test(n)), `only the registered cookies: ${names}`);
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  assert.ok(/Hello, Holder B/.test(view.dom.text), 'with the "Auth0" cookie the app signs itself in');
  noCanary(view.dom.html + view.dom.text + view.finalUrl, 'target Chrome (sso)');
});

// The password manager fills in the RUT with dots and hyphen, but by hand it is typed without a format. The strict site
// only accepts 12.345.678-5 and has no formatter of its own: if it signs in, it's because the doorman wrote it that way.
test('RUT: typed without a format, the doorman writes it the way the site requires', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'bank-strict', reason: 'Test the RUT <with dots>' });
  assert.equal(r.status, 201);
  const phone = httpPhone(r.json.approval_url);
  const { final } = await phone.approve({ username: B.rut.replace('-', ''), password: B.password });
  approvalResponses.push(...phone.bodies);
  assert.match(final.text, /<section class="card hero tone-ok">.*<h1 class="result-title">Done<\/h1>/);
  assert.match(final.text, /Reason given by Test Agent<\/p><p class="reason-text">Test the RUT &lt;with dots&gt;/);
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', `state ${st.state}: ${JSON.stringify(st.error)}`);
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  assert.ok(/Hello, Holder B/.test(view.dom.text), 'the agent must see the protected page');
  noCanary(view.dom.html + view.dom.text + view.finalUrl, 'target Chrome (strict RUT)');

  // Control: the same site with rutFormat "plain" doesn't sign in (the site really does require the format).
  await clearCookies(target.cdpUrl);
  const failedBefore = fake.stats.failedLogins;
  const r2 = await api('POST', '/v1/login_request', { site: 'bank-strict-plain' });
  const phone2 = httpPhone(r2.json.approval_url);
  await phone2.approve({ username: B.rut, password: B.password });
  approvalResponses.push(...phone2.bodies);
  const st2 = await waitTerminal(api, r2.json.request_id);
  assert.equal(st2.state, 'failed');
  assert.equal(st2.error.code, 'login_rejected');
  assert.equal(fake.stats.failedLogins, failedBefore + 1);
  assert.deepEqual((await listCookieNames(target.cdpUrl)).filter((c) => c.domain === '127.0.0.1'), []);
});

// Read-back: a mask that only understands keystrokes mangles a RUT that is filled in all at once. The doorman reads
// it back from the field, notices, clears it and types it; that way it signs in. Nothing it reads goes to the log.
test('fields: a mask that only understands keystrokes: the doorman notices when reading the field back and retypes it', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'bank-mask' });
  const phone = httpPhone(r.json.approval_url);
  await phone.approve({ username: B.rut, password: B.password });
  approvalResponses.push(...phone.bodies);
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'delivered', `state ${st.state}: ${JSON.stringify(st.error)}`);
  const retries = broker.logLines().filter((l) => l.event === 'input_retry' && l.request_id === r.json.request_id);
  assert.deepEqual(retries.map((l) => [l.field, l.mode]), [['username', 'type']], 'one retry, typing the username');
  const view = await inspectTarget(target.cdpUrl, st.result.landing_url);
  assert.ok(/Hello, Holder B/.test(view.dom.text), 'the agent must see the protected page');
});

// If the site cuts what is typed (the RUT with dots doesn't fit, or the password), the doorman submits nothing: a
// sign-in with a truncated password would count as a failed attempt and could lock the account.
test('fields: a field that cuts what is typed fails with input_mismatch before submitting', async () => {
  for (const [site, field, text] of [
    ['bank-short-rut', 'username', /The site changed the RUT while it was typed/],
    ['bank-short-password', 'password', /The site didn’t receive the full password/],
  ]) {
    await clearCookies(target.cdpUrl);
    const before = { logins: fake.stats.logins, failed: fake.stats.failedLogins };
    const r = await api('POST', '/v1/login_request', { site });
    const phone = httpPhone(r.json.approval_url);
    const { final } = await phone.approve({ username: B.rut, password: B.password });
    approvalResponses.push(...phone.bodies);
    const st = await waitTerminal(api, r.json.request_id);
    assert.equal(st.state, 'failed', site);
    assert.equal(st.error.code, 'input_mismatch', site);
    assert.equal(st.error.field, field, site);
    noCanary(JSON.stringify(st), `${site} error in the API`);
    assert.deepEqual({ logins: fake.stats.logins, failed: fake.stats.failedLogins }, before, `${site}: nothing was submitted to the site`);
    assert.match(final.text, text);
    assert.match(final.text, /<li class="failed"><span class="icon" aria-hidden="true"><svg[^>]*>.*?<\/svg><\/span><span class="text"><span class="vh">Failed: <\/span>Signing in with your details<\/span><\/li>/);
    const retries = broker.logLines().filter((l) => l.event === 'input_retry' && l.request_id === r.json.request_id);
    assert.equal(retries.length, 1, `${site}: a single retry`);
  }
});

test('plan B: the doorman runs the registered action and returns only the result', async () => {
  await clearCookies(target.cdpUrl);
  const r = await api('POST', '/v1/login_request', { site: 'fake-bank', mode: 'action', action: 'last-transaction' });
  assert.equal(r.status, 201);
  const { final } = await httpPhone(r.json.approval_url).approve({ username: B.rut, password: B.password });
  assert.match(final.text, /Done/);
  const st = await waitTerminal(api, r.json.request_id);
  assert.equal(st.state, 'completed');
  assert.match(st.result.output.transaction, /Supermarket/);
  assert.equal(st.result.output.balance, '$1.234.567');
  const names = (await listCookieNames(target.cdpUrl)).filter((c) => c.domain === '127.0.0.1');
  assert.deepEqual(names, [], 'in plan B the target Chrome receives no cookies');
});

test('the canary does not show up in the doorman’s stdout/stderr/log (with DEBUG=pw:* on) or in the API', async () => {
  assert.ok(smsCodes.length >= 1, 'at least one SMS code was used');
  const outputs = {
    stdout: broker.stdout(),
    stderr: broker.stderr(),
    'doorman log': fs.readFileSync(path.join(broker.dataDir, 'logs', 'doorman.log')),
    'API responses': Buffer.from(apiResponses.join('\n')),
    'approval page responses': Buffer.from(approvalResponses.join('\n')),
  };
  for (const [label, buf] of Object.entries(outputs)) {
    noCanary(buf, label);
    // Screenshots only go on the approval page: never in outputs, the log or the API (/9j/ = start of a base64 JPEG).
    if (label !== 'approval page responses') assert.doesNotMatch(buf.toString('latin1'), /data:image|\/9j\/[A-Za-z0-9+/]{16}/, `screenshot in ${label}`);
    for (const code of smsCodes) {
      if (label !== 'approval page responses') assert.ok(!buf.toString('utf8').includes(code), `SMS code in ${label}`);
    }
  }
  assert.ok(!fs.existsSync(path.join(root, 'pw-debug.log')), 'Playwright’s DEBUG_FILE must not be created');
  assert.ok(approvalResponses.length > 3, 'the approval responses were captured');
  assert.ok(approvalResponses.some((t) => t.includes('data:image/jpeg;base64,')), 'the checked responses include screenshots');
});

test('the canary is in none of the doorman’s files (including the copy of the live profile) and there are no screenshots on disk', async () => {
  const insp = path.join(broker.dataDir, 'inspection');
  const copies = fs.readdirSync(insp);
  assert.ok(copies.length >= 3, 'there are copies of the live profile of each sign-in');
  const scan = scanDirIndependent(broker.dataDir, A);
  const scanB = scanDirIndependent(broker.dataDir, B);
  assert.ok(scan.files > 100, `${scan.files} files were checked`);
  assert.deepEqual(scan.findings, [], 'canary A in the doorman’s files');
  assert.deepEqual(scanB.findings, [], 'canary B in the doorman’s files');
  assert.deepEqual(scan.images, [], 'there must be no screenshots on disk');
  const leftovers = fs.readdirSync(path.join(broker.dataDir, 'tmp')).filter((n) => /playwright|chrom/i.test(n));
  assert.deepEqual(leftovers, [], 'the temporary profile of the doorman’s Chrome is deleted on close');
  // the doorman itself checked the files on every successful sign-in (SMS, no SMS, slow load, SSO, strict RUT, mask, plan B)
  const logs = broker.logLines().filter((l) => l.event === 'leak_check');
  assert.equal(logs.length, 7);
  assert.ok(logs.every((l) => l.clean === true && l.files_scanned > 50), 'the doorman’s own file check');
});

test('target Chrome: its profile on disk and its output do not contain the canary', async () => {
  await target.stop();
  const scan = scanDirIndependent(target.dir, A);
  const scanB = scanDirIndependent(target.dir, B);
  assert.ok(scan.files > 20, 'the target Chrome profile was checked');
  assert.deepEqual(scan.findings, [], 'canary A in the target Chrome profile');
  assert.deepEqual(scanB.findings, [], 'canary B in the target Chrome profile');
  noCanary(target.output(), 'stdout/stderr of the target Chrome');
});
