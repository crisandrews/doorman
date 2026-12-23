#!/usr/bin/env node
// Minimal client so the agent can use the doorman from a terminal or a skill.
//   node scripts/agent-client.js sites
//   node scripts/agent-client.js request <site> [--action <name>] [--reason "why"]
//   node scripts/agent-client.js status <request_id>
//   node scripts/agent-client.js cancel <request_id>
//   node scripts/agent-client.js forget <site>          → forgets that site's remembered password
//   node scripts/agent-client.js propose <file.json|-> [--action <name>] [--reason "why"]
//                                                       → a site that isn't in the list (needs newSites.enabled): the
//                                                         definition (same keys as a site in the configuration) goes to
//                                                         the owner, who approves its exact address on the phone
//   node scripts/agent-client.js forget-site <site>     → forgets a site the owner added from the phone
//   node scripts/agent-client.js -h | --help            → usage
// Token: DOORMAN_AGENT_TOKEN_FILE (default ~/.config/doorman/agent-token), read only right before the first API call:
// usage and argument errors never touch it. API: DOORMAN_API.
//
// "request" prints the request's JSON:
// - With a link (approval_url): send it to the owner to approve.
// - With a remembered password (auto: true) it waits for the result. If the site asks for an SMS code, it prints the
//   needs_otp status with otp_url: send that link to the owner. If the automatic sign-in didn't end well
//   (error.fallback = "approval"), it asks again and prints the new request, with its approval link, and what happened
//   to the automatic one in fallback_from. It warns on stderr: the owner must be told about every automatic sign-in.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const api = process.env.DOORMAN_API || 'http://127.0.0.1:8711';
const tokenFile = process.env.DOORMAN_AGENT_TOKEN_FILE || path.join(os.homedir(), '.config', 'doorman', 'agent-token');
const WAIT_AUTO_MS = Number(process.env.DOORMAN_WAIT_AUTO_MS) || 150000;
const TERMINAL = new Set(['delivered', 'completed', 'failed', 'blocked', 'expired', 'rejected', 'cancelled']);
const USAGE =
  'Usage: agent-client.js sites | request <site> [--action X] [--reason "why"] | propose <file.json|-> [--action X] [--reason "why"] | status <id> | cancel <id> | forget <site> | forget-site <site>';

let token = null;
function agentToken() {
  if (token === null) token = fs.readFileSync(tokenFile, 'utf8').trim();
  return token;
}

async function call(method, p, body) {
  const r = await fetch(api + p, {
    method,
    headers: { authorization: `Bearer ${agentToken()}`, 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await r.json().catch(() => ({}));
  return { status: r.status, json };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Automatic sign-in: wait for the result or until the site asks for the code.
async function waitAuto(id) {
  const deadline = Date.now() + WAIT_AUTO_MS;
  let last = null;
  while (Date.now() < deadline) {
    last = await call('GET', `/v1/requests/${encodeURIComponent(id)}`);
    if (last.status !== 200 || TERMINAL.has(last.json.state) || last.json.state === 'needs_otp') return last;
    await sleep(1000);
  }
  return last;
}

async function request(body) {
  let res = await call('POST', '/v1/login_request', body);
  if (res.status !== 201 || !res.json.auto) return res;
  const site = res.json.site?.name || body.site;
  console.error(`Automatic sign-in with the remembered password on ${site}: tell the owner.`);
  res = await waitAuto(res.json.request_id);
  const st = res.json;
  if (st.state === 'needs_otp' && st.otp_url) {
    console.error('The site is asking for the SMS code: send otp_url to the owner.');
    return res;
  }
  if (st.error?.fallback === 'approval') {
    console.error(`The automatic sign-in didn't end well (${st.error.code}${st.error.forgotten ? ', password forgotten' : ''}): asking again with approval.`);
    const again = await call('POST', '/v1/login_request', body);
    return { status: again.status, json: { ...again.json, fallback_from: { request_id: st.request_id, state: st.state, error: st.error } } };
  }
  return { status: TERMINAL.has(st.state) && !['delivered', 'completed'].includes(st.state) ? 409 : res.status, json: st };
}

const [cmd, arg, ...rest] = process.argv.slice(2);
if (cmd === '-h' || cmd === '--help') {
  console.log(USAGE);
  process.exit(0);
}
if (!(cmd === 'sites' || (['request', 'propose', 'status', 'cancel', 'forget', 'forget-site'].includes(cmd) && arg))) {
  console.error(USAGE);
  process.exit(2);
}
// propose: the definition comes from a file (or stdin with "-"), read and checked as JSON before touching the token.
let newSite;
if (cmd === 'propose') {
  try {
    newSite = JSON.parse(fs.readFileSync(arg === '-' ? 0 : arg, 'utf8'));
  } catch (err) {
    console.error(`propose: the site definition must be a JSON file (${err.code || 'invalid JSON'})`);
    process.exit(2);
  }
  if (!newSite || typeof newSite !== 'object' || Array.isArray(newSite)) {
    console.error('propose: the site definition must be a JSON object');
    process.exit(2);
  }
}
let res;
if (cmd === 'sites') res = await call('GET', '/v1/sites');
else if ((cmd === 'request' || cmd === 'propose') && arg) {
  const opt = (name) => {
    const i = rest.indexOf(name);
    return i >= 0 ? rest[i + 1] : undefined;
  };
  const body = cmd === 'propose' ? { new_site: newSite } : { site: arg };
  const action = opt('--action');
  if (action !== undefined) Object.assign(body, { mode: 'action', action });
  // The reason is shown on the approval page ("Reason given by …"): one line, up to 140 characters.
  const reason = opt('--reason');
  if (reason !== undefined) body.reason = reason;
  res = await request(body);
  if (res.status === 201 && res.json.new_site && res.json.approval_url) {
    console.error('New site: send approval_url to the owner. The page shows its exact address; if they approve and it signs in, it is added and later requests use its id.');
  }
} else if (cmd === 'status' && arg) res = await call('GET', `/v1/requests/${encodeURIComponent(arg)}`);
else if (cmd === 'cancel' && arg) res = await call('POST', `/v1/requests/${encodeURIComponent(arg)}/cancel`);
else if (cmd === 'forget' && arg) res = await call('POST', `/v1/sites/${encodeURIComponent(arg)}/forget`);
else if (cmd === 'forget-site' && arg) res = await call('POST', `/v1/sites/${encodeURIComponent(arg)}/forget_site`);
console.log(JSON.stringify(res.json, null, 2));
process.exit(res.status < 400 ? 0 : 1);
