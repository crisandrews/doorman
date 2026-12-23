#!/usr/bin/env node
// The doorman's entry point: the local API for the agent + the approval page (loopback only; in production it is
// exposed only through `tailscale serve`).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { scrubDebugEnv } from './pw.js';
import { loadConfig } from './config.js';
import { configureLog, logger } from './log.js';
import { RequestStore } from './store.js';
import { createApiHandler } from './api.js';
import { createApprovalHandler } from './approval.js';
import { runLogin, runPreview } from './login.js';
import { ocrAvailable } from './ocr.js';
import { Vault, finishRemember } from './remember.js';
import { createNewSites, finishNewSite } from './newsites.js';

scrubDebugEnv();
process.umask(0o077);

// Test suite only: lets a proposed site be the local fake site (loopback, http, any port). The production install
// never sets it.
const testLoopbackSites = process.env.DOORMAN_TEST_ALLOW_LOOPBACK_SITES === '1';
delete process.env.DOORMAN_TEST_ALLOW_LOOPBACK_SITES;

const configPath = process.env.DOORMAN_CONFIG || process.argv[2];
if (!configPath) {
  process.stderr.write('Usage: DOORMAN_CONFIG=/path/config.json DOORMAN_AGENT_TOKEN=... node src/server.js\n');
  process.exit(2);
}
const cfg = loadConfig(configPath);

let agentToken = process.env.DOORMAN_AGENT_TOKEN || null;
delete process.env.DOORMAN_AGENT_TOKEN; // child processes (Chrome, OCR) don't inherit it
if (!agentToken && cfg.agentTokenFile) agentToken = fs.readFileSync(cfg.agentTokenFile, 'utf8').trim();
if (!agentToken || agentToken.length < 32) {
  process.stderr.write('Missing agent token (DOORMAN_AGENT_TOKEN or agentTokenFile, at least 32 characters).\n');
  process.exit(2);
}

fs.mkdirSync(cfg.dataDir, { recursive: true, mode: 0o700 });
fs.chmodSync(cfg.dataDir, 0o700);
for (const d of ['logs', 'profiles', 'tmp']) fs.mkdirSync(path.join(cfg.dataDir, d), { recursive: true, mode: 0o700 });
// Every temporary file (Playwright, Chrome) stays inside dataDir, which is scanned before anything is delivered.
process.env.TMPDIR = path.join(cfg.dataDir, 'tmp');

configureLog({ file: path.join(cfg.dataDir, 'logs', 'doorman.log') });

if (cfg.checks.screenshotOcr === 'required' && !ocrAvailable()) {
  logger.error('startup_failed', { reason: 'ocr_unavailable', hint: 'npm run build' });
  process.exit(3);
}

const store = new RequestStore(cfg);
const runners = new Set();
let apiBaseUrl = null;
let approvalBaseUrl = null;
let approvalLocalUrl = null;

// "Remember on this Mac" (off unless remember.enabled): an encrypted vault in dataDir/remembered.
const vault = cfg.remember.enabled ? new Vault({ dir: path.join(cfg.dataDir, 'remembered'), maxAutoPerDay: cfg.remember.maxAutoPerDay }) : null;

// The doorman's own addresses, which a new site can never be: the public name of the approval page and the loopback
// ports of the API, the approval page and the agent's Chrome.
function ownHosts() {
  const names = new Set();
  const hostPorts = new Set();
  if (cfg.approval.publicBaseUrl) names.add(new URL(cfg.approval.publicBaseUrl).hostname.toLowerCase());
  for (const h of cfg.approval.allowedHosts || []) {
    try {
      names.add(new URL(`http://${h}`).hostname.toLowerCase());
    } catch {
      // not a host: ignored
    }
  }
  for (const base of [apiBaseUrl, approvalLocalUrl, cfg.target.cdpUrl]) {
    if (!base) continue;
    const port = new URL(base).port;
    for (const host of ['127.0.0.1', 'localhost', '[::1]']) hostPorts.add(`${host}:${port}`);
  }
  return { names: [...names], hostPorts: [...hostPorts] };
}

// Sites the owner adds from the phone (off unless newSites.enabled): saved in dataDir/sites. See src/newsites.js.
const newSites = cfg.newSites.enabled
  ? createNewSites({ cfg, dir: path.join(cfg.dataDir, 'sites'), allowLoopback: testLoopbackSites, own: ownHosts })
  : null;

if (vault || newSites) {
  store.beforeFinish = (req, state, extra) => {
    if (newSites) {
      try {
        finishNewSite(newSites, vault, req, state, extra);
      } catch (err) {
        logger.error('new_site_finish_error', { request_id: req.id, err: { name: err?.name } });
      }
    }
    if (vault) finishRemember(vault, req, state, extra);
  };
}

function track(p) {
  runners.add(p);
  p.finally(() => runners.delete(p));
}

const guard = newSites?.guard || null;

function startLogin(req, creds) {
  track(runLogin({ req, store, cfg, creds, guard }).catch(() => {}));
}

// A new site always gets the preview: it is part of what the owner checks before approving it.
function startPreview(req) {
  if (cfg.approval.preview || req.proposal) track(runPreview({ req, cfg, guard }).catch(() => {}));
}

const apiServer = http.createServer(
  createApiHandler({ cfg, store, agentToken, approvalBase: () => approvalBaseUrl, apiBase: () => apiBaseUrl, vault, startLogin, startPreview, newSites }),
);
const approvalServer = http.createServer(createApprovalHandler({ cfg, store, startLogin, publicBase: () => approvalBaseUrl, vault, newSites }));
for (const s of [apiServer, approvalServer]) {
  s.headersTimeout = 20000;
  s.requestTimeout = 30000;
}

function listen(server, host, port) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server.address().port));
  });
}

const apiPort = await listen(apiServer, cfg.api.host, cfg.api.port);
const approvalPort = await listen(approvalServer, cfg.approval.host, cfg.approval.port);
apiBaseUrl = `http://127.0.0.1:${apiPort}`;
approvalLocalUrl = `http://127.0.0.1:${approvalPort}`;
approvalBaseUrl = cfg.approval.publicBaseUrl ? cfg.approval.publicBaseUrl.replace(/\/$/, '') : approvalLocalUrl;

logger.info('listening', {
  api: apiBaseUrl,
  approval_local: `http://127.0.0.1:${approvalPort}`,
  approval_public: approvalBaseUrl,
  sites: [...cfg.sites.keys()],
  ocr: ocrAvailable(),
  remember: Boolean(vault),
  new_sites: newSites ? { per_day: newSites.maxPerDay, learned: newSites.learned.all().map((s) => s.id) } : false,
  preview: cfg.approval.preview,
  target: cfg.target.cdpUrl ? new URL(cfg.target.cdpUrl).host : null,
  pid: process.pid,
});

if (newSites && testLoopbackSites) logger.warn('new_sites_test_loopback', { note: 'test suite only: new sites may be on loopback' });

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info('shutdown', { signal });
  store.close();
  apiServer.close();
  approvalServer.close();
  apiServer.closeAllConnections?.();
  approvalServer.closeAllConnections?.();
  await Promise.race([Promise.allSettled([...runners]), new Promise((r) => setTimeout(r, 5000))]);
  process.exit(0);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('uncaughtException', (err) => {
  logger.error('uncaught', { err: { name: err?.name } });
});
process.on('unhandledRejection', (err) => {
  logger.error('unhandled_rejection', { err: { name: err?.name } });
});
