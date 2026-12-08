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

scrubDebugEnv();
process.umask(0o077);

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

// "Remember on this Mac" (off unless remember.enabled): an encrypted vault in dataDir/remembered.
const vault = cfg.remember.enabled ? new Vault({ dir: path.join(cfg.dataDir, 'remembered'), maxAutoPerDay: cfg.remember.maxAutoPerDay }) : null;
if (vault) store.beforeFinish = (req, state, extra) => finishRemember(vault, req, state, extra);

function track(p) {
  runners.add(p);
  p.finally(() => runners.delete(p));
}

function startLogin(req, creds) {
  track(runLogin({ req, store, cfg, creds }).catch(() => {}));
}

function startPreview(req) {
  if (cfg.approval.preview) track(runPreview({ req, cfg }).catch(() => {}));
}

const apiServer = http.createServer(
  createApiHandler({ cfg, store, agentToken, approvalBase: () => approvalBaseUrl, apiBase: () => apiBaseUrl, vault, startLogin, startPreview }),
);
const approvalServer = http.createServer(createApprovalHandler({ cfg, store, startLogin, publicBase: () => approvalBaseUrl, vault }));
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
approvalBaseUrl = cfg.approval.publicBaseUrl ? cfg.approval.publicBaseUrl.replace(/\/$/, '') : `http://127.0.0.1:${approvalPort}`;

logger.info('listening', {
  api: apiBaseUrl,
  approval_local: `http://127.0.0.1:${approvalPort}`,
  approval_public: approvalBaseUrl,
  sites: [...cfg.sites.keys()],
  ocr: ocrAvailable(),
  remember: Boolean(vault),
  preview: cfg.approval.preview,
  target: cfg.target.cdpUrl ? new URL(cfg.target.cdpUrl).host : null,
  pid: process.pid,
});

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
