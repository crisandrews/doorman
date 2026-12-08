// JSON-lines logger with a safety net: if a line contains an active secret (in any of its encodings), the line is
// replaced by a notice without content.
import fs from 'node:fs';
import path from 'node:path';
import { textNeedles } from './leakscan.js';

const guarded = new Map(); // handle -> secrets[]
let logFile = null;
let echoToStdout = true;

export function configureLog({ file, stdout = true }) {
  logFile = file || null;
  echoToStdout = stdout;
  if (logFile) fs.mkdirSync(path.dirname(logFile), { recursive: true, mode: 0o700 });
}

// Registers active secrets; returns a function that unregisters them.
export function guardSecrets(secrets) {
  const handle = Symbol('secrets');
  guarded.set(handle, secrets);
  return () => guarded.delete(handle);
}

export function containsGuardedSecret(line) {
  if (guarded.size === 0) return false;
  const lower = line.toLowerCase();
  for (const secrets of guarded.values()) {
    for (const s of secrets) {
      for (const n of textNeedles(s)) {
        if (n.ci ? lower.includes(n.lower) : line.includes(n.v)) return true;
      }
    }
  }
  return false;
}

function sanitize(value, depth = 0) {
  if (value == null) return value;
  if (typeof value === 'string') return value.length > 300 ? value.slice(0, 300) + '…' : value;
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (value instanceof Error) return { name: value.name, code: value.code || null };
  if (depth > 3) return '[depth]';
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => sanitize(v, depth + 1));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, 50)) out[k] = sanitize(v, depth + 1);
    return out;
  }
  return String(value).slice(0, 100);
}

export function log(level, event, fields = {}) {
  const rec = { ts: new Date().toISOString(), level, event };
  for (const [k, v] of Object.entries(fields)) rec[k] = sanitize(v);
  let line = JSON.stringify(rec);
  if (containsGuardedSecret(line)) {
    line = JSON.stringify({ ts: rec.ts, level: 'warn', event: 'log_suppressed', reason: 'secret_detected', original_event: String(event).slice(0, 60) });
    if (containsGuardedSecret(line)) line = JSON.stringify({ ts: rec.ts, level: 'warn', event: 'log_suppressed' });
  }
  if (echoToStdout) process.stdout.write(line + '\n');
  if (logFile) {
    try {
      fs.appendFileSync(logFile, line + '\n', { mode: 0o600 });
    } catch {
      // the service keeps running without a log file
    }
  }
}

export const logger = {
  info: (event, fields) => log('info', event, fields),
  warn: (event, fields) => log('warn', event, fields),
  error: (event, fields) => log('error', event, fields),
};
