// Resolves playwright-core and the Chrome executable. Before Playwright is loaded, the variables that turn on its
// debug logs are cleared (DEBUG=pw:* would print the typed values).
import { createRequire } from 'node:module';
import fs from 'node:fs';

const require = createRequire(import.meta.url);

export function scrubDebugEnv(env = process.env) {
  for (const k of ['DEBUG', 'DEBUG_FILE', 'DEBUG_COLORS', 'PWDEBUG', 'PW_DEBUG', 'PLAYWRIGHT_DEBUG']) delete env[k];
}

let cached = null;
export function loadPlaywright() {
  if (cached) return cached;
  scrubDebugEnv();
  const candidates = [process.env.DOORMAN_PLAYWRIGHT_CORE, 'playwright-core'].filter(Boolean);
  for (const c of candidates) {
    try {
      cached = require(c);
      return cached;
    } catch {
      // try the next one
    }
  }
  throw new Error('playwright-core not found: run "npm install" or set DOORMAN_PLAYWRIGHT_CORE');
}

export function chromeExecutable(configured) {
  const candidates = [configured, process.env.DOORMAN_CHROME, '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean);
  for (const c of candidates) if (fs.existsSync(c)) return c;
  throw new Error('Chrome not found: set browser.executablePath or DOORMAN_CHROME');
}
