#!/usr/bin/env node
// Builds the OCR helper (macOS Vision) into build/ocr-vision when it is missing or out of date.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const src = path.join(root, 'tools', 'ocr-vision.swift');
const out = path.join(root, 'build', 'ocr-vision');

function stale() {
  try {
    return fs.statSync(out).mtimeMs < fs.statSync(src).mtimeMs;
  } catch {
    return true;
  }
}

if (process.platform !== 'darwin') {
  console.log('[build-ocr] not macOS: skipping the OCR helper (set checks.screenshotOcr to "best-effort" or "off").');
  process.exit(0);
}

if (!stale()) {
  console.log('[build-ocr] build/ocr-vision is up to date.');
  process.exit(0);
}

fs.mkdirSync(path.dirname(out), { recursive: true });
try {
  execFileSync('swiftc', ['-O', src, '-o', out], { stdio: ['ignore', 'inherit', 'inherit'] });
  console.log('[build-ocr] done: build/ocr-vision');
} catch (err) {
  console.error('[build-ocr] could not compile it (are the Xcode Command Line Tools installed?).');
  process.exit(1);
}
