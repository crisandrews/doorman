// OCR of in-memory screenshots (PNG over stdin to the Vision helper). Nothing is written to disk.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const OCR_BIN = process.env.DOORMAN_OCR_BIN || path.join(ROOT, 'build', 'ocr-vision');

export function ocrAvailable() {
  try {
    fs.accessSync(OCR_BIN, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function ocrPng(png, { timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(OCR_BIN, [], { stdio: ['pipe', 'pipe', 'ignore'], env: { PATH: '/usr/bin:/bin' } });
    const chunks = [];
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('ocr_timeout'));
    }, timeoutMs);
    child.stdout.on('data', (d) => chunks.push(d));
    child.on('error', () => {
      clearTimeout(timer);
      reject(new Error('ocr_spawn_failed'));
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code !== 0) return reject(new Error('ocr_failed'));
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    child.stdin.on('error', () => {});
    child.stdin.end(png);
  });
}
