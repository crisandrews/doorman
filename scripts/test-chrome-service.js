#!/usr/bin/env node
// Quick check of the doorman's headless Chrome in the service's real context: scripts/install-production.sh runs it as
// a temporary LaunchDaemon of _doorman (no GUI session) BEFORE loading the real service. It uses the same launch as
// the sign-in (launchDoormanChrome), opens a local page (no network), takes an in-memory screenshot and runs it
// through the Vision OCR with the same detector as the leak check. It visits no sites and uses no credentials; the
// marker is random and not a secret. Everything temporary lives in a directory that is deleted at the end.
//
// Usage: DOORMAN_CONFIG=/opt/doorman/config.json node scripts/test-chrome-service.js
// Last line: "TEST_OK …" (exits 0) or "TEST_FAILED step=… …" (exits 1).
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scrubDebugEnv } from '../src/pw.js';
import { loadConfig } from '../src/config.js';
import { launchDoormanChrome } from '../src/login.js';
import { ocrAvailable, ocrPng } from '../src/ocr.js';
import { buildSecrets, scanOcr } from '../src/leakscan.js';

scrubDebugEnv();
process.umask(0o077);

const started = Date.now();
let step = 'config';
let workDir = null;
let browser = null;

function say(msg) {
  process.stdout.write(`${msg}\n`);
}

function finish(ok, detail) {
  if (workDir) fs.rmSync(workDir, { recursive: true, force: true });
  const ms = Date.now() - started;
  say(ok ? `TEST_OK ${detail} ms=${ms}` : `TEST_FAILED step=${step} ${detail} ms=${ms}`);
  process.exit(ok ? 0 : 1);
}

const guard = setTimeout(async () => {
  try {
    await browser?.close();
  } catch {}
  finish(false, 'error=timeout_120s');
}, 120_000);

try {
  const configPath = process.env.DOORMAN_CONFIG || process.argv[2];
  if (!configPath) throw new Error('DOORMAN_CONFIG is not set');
  const cfg = loadConfig(configPath);
  const me = os.userInfo();
  say(`user: ${me.username} (uid ${me.uid}) · HOME=${process.env.HOME || '(no HOME)'}`);
  say(`chrome: ${cfg.browser.executablePath || '(default)'}`);

  // Like the service: temporary files inside dataDir/tmp (if it exists and is writable).
  step = 'temp_dir';
  const preferred = path.join(cfg.dataDir, 'tmp');
  let base = os.tmpdir();
  try {
    fs.mkdirSync(preferred, { recursive: true, mode: 0o700 });
    fs.accessSync(preferred, fs.constants.W_OK);
    base = preferred;
  } catch {
    // outside the service (for example, another user trying it): use the system's temp directory
  }
  workDir = fs.mkdtempSync(path.join(base, 'chrome-test-'));
  process.env.TMPDIR = workDir;

  step = 'launch_chrome';
  browser = await launchDoormanChrome({ cfg, tmpDir: workDir });
  say(`chrome started: version ${browser.version()}`);

  step = 'page';
  const context = await browser.newContext({ acceptDownloads: false, serviceWorkers: 'block', viewport: { width: 1280, height: 900 }, locale: cfg.browser.locale });
  await context.route('**/*', (route) => route.abort('blockedbyclient')); // no network
  const page = await context.newPage();
  const alphabet = 'ACEFHJKMNPRTUVWXY3479';
  let marker = '';
  for (let i = 0; i < 14; i++) marker += alphabet[crypto.randomInt(alphabet.length)];
  await page.setContent(
    `<!doctype html><html><body style="margin:40px;font:48px Menlo,monospace;background:#fff;color:#000"><p>TEST ${marker}</p></body></html>`,
  );

  step = 'screenshot';
  let png = await page.screenshot({ fullPage: true, type: 'png', animations: 'disabled', caret: 'hide', timeout: 15000 });
  say(`in-memory screenshot: ${png.length} bytes`);

  step = 'ocr';
  if (cfg.checks.screenshotOcr !== 'off') {
    if (!ocrAvailable()) throw new Error('ocr_unavailable (build/ocr-vision is missing)');
    const text = await ocrPng(png);
    png = null;
    const found = scanOcr(text, buildSecrets({ password: marker })).length > 0;
    if (!found) throw new Error('the OCR did not read the marker in the screenshot');
    say('ocr (Vision): read the marker');
  }

  step = 'close';
  await context.close();
  await browser.close();
  browser = null;
  clearTimeout(guard);
  finish(true, `chrome=ok screenshot=ok ocr=${cfg.checks.screenshotOcr === 'off' ? 'skipped' : 'ok'}`);
} catch (err) {
  clearTimeout(guard);
  try {
    await browser?.close();
  } catch {}
  const msg = String(err?.message || err).split('\n')[0].slice(0, 240);
  finish(false, `error=${err?.name || 'Error'}: ${msg}`);
}
