// Leak detector: looks for a secret (and its usual encodings) in text, buffers, files and OCR text.
// It never returns the matched fragment: only WHERE and WHICH variant.
import fs from 'node:fs';
import path from 'node:path';

const MIN_TEXT_NEEDLE = 4;
const MIN_B64_NEEDLE = 8;
const MIN_OCR_NEEDLE = 8;

function htmlEsc(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function jsonEsc(s) {
  return JSON.stringify(s).slice(1, -1);
}
function jsonEscAscii(s) {
  return jsonEsc(s).replace(/[\u0080-￿]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}
function formEnc(s) {
  // The same as a browser submitting application/x-www-form-urlencoded.
  return new URLSearchParams({ x: s }).toString().slice(2);
}
function b64url(s) {
  return s.replace(/\+/g, '-').replace(/\//g, '_');
}

// Base64 of the secret embedded in a larger stream: 3 possible alignments. The characters tainted by unknown
// neighbouring bytes are trimmed.
function base64Aligned(bytes) {
  const out = [];
  for (let k = 0; k < 3; k++) {
    const buf = Buffer.concat([Buffer.alloc(k), bytes]);
    const fullChars = Math.floor(buf.length / 3) * 4;
    const drop = k === 0 ? 0 : k === 1 ? 2 : 3;
    const needle = buf.toString('base64').slice(0, fullChars).slice(drop);
    if (needle.length >= MIN_B64_NEEDLE) out.push(needle);
  }
  return out;
}

// Usual forms of a Chilean RUT: 12345678K, 12345678-K, 12.345.678-K.
export function rutForms(value) {
  const compact = String(value).replace(/[^0-9kK]/g, '').toUpperCase();
  if (!/^[0-9]{7,8}[0-9K]$/.test(compact)) return [];
  const body = compact.slice(0, -1);
  const dv = compact.slice(-1);
  const dotted = body.replace(/\B(?=(\d{3})+(?!\d))/g, '.') + '-' + dv;
  return [compact, `${body}-${dv}`, dotted];
}

const textCache = new WeakMap();
const bufCache = new WeakMap();
const ocrCache = new WeakMap();

function bases(secret) {
  const list = [secret.value];
  if (secret.kind === 'rut') list.push(...rutForms(secret.value));
  return [...new Set(list.filter((v) => typeof v === 'string' && v.length > 0))];
}

export function textNeedles(secret) {
  if (textCache.has(secret)) return textCache.get(secret);
  const map = new Map();
  const add = (v, label, ci, min = MIN_TEXT_NEEDLE) => {
    if (typeof v !== 'string' || v.length < min || map.has(v)) return;
    map.set(v, { v, lower: v.toLowerCase(), label, ci });
  };
  for (const b of bases(secret)) {
    add(b, 'raw', true);
    add(encodeURIComponent(b), 'url', true);
    add(encodeURIComponent(encodeURIComponent(b)), 'url2', true);
    add(formEnc(b), 'form', true);
    add(htmlEsc(b), 'html', true);
    add(jsonEsc(b), 'json', true);
    add(jsonEscAscii(b), 'json_ascii', true);
    add(Buffer.from(b, 'utf8').toString('hex'), 'hex', true);
    const encodings = /[^\x00-\xff]/.test(b) ? ['utf8'] : ['utf8', 'latin1'];
    for (const enc of encodings) {
      for (const n of base64Aligned(Buffer.from(b, enc))) {
        add(n, 'base64', false, MIN_B64_NEEDLE);
        add(b64url(n), 'base64url', false, MIN_B64_NEEDLE);
      }
    }
  }
  const list = [...map.values()];
  textCache.set(secret, list);
  return list;
}

function lowerAscii(buf) {
  const out = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i++) {
    const c = buf[i];
    out[i] = c >= 65 && c <= 90 ? c + 32 : c;
  }
  return out;
}

export function bufferNeedles(secret) {
  if (bufCache.has(secret)) return bufCache.get(secret);
  const list = [];
  const seen = new Set();
  const add = (buf, label, ci) => {
    const key = (ci ? 'i:' : 's:') + buf.toString('hex');
    if (buf.length < MIN_TEXT_NEEDLE || seen.has(key)) return;
    seen.add(key);
    list.push({ buf, lower: ci ? lowerAscii(buf) : buf, label, ci });
  };
  for (const n of textNeedles(secret)) add(Buffer.from(n.v, 'utf8'), n.label, n.ci);
  for (const b of bases(secret)) {
    add(Buffer.from(b, 'utf16le'), 'utf16le', true);
    if (/[\x80-\xff]/.test(b) && !/[^\x00-\xff]/.test(b)) add(Buffer.from(b, 'latin1'), 'latin1', true);
  }
  bufCache.set(secret, list);
  return list;
}

export function normOcr(s) {
  return String(s)
    .toUpperCase()
    .replace(/[OQ]/g, '0')
    .replace(/[IL|!]/g, '1')
    .replace(/S/g, '5')
    .replace(/B/g, '8')
    .replace(/Z/g, '2')
    .replace(/G/g, '6')
    .replace(/[^A-Z0-9]/g, '');
}

export function ocrNeedles(secret) {
  if (ocrCache.has(secret)) return ocrCache.get(secret);
  const set = new Set();
  for (const b of bases(secret)) {
    const full = normOcr(b);
    if (full.length >= MIN_OCR_NEEDLE) set.add(full);
    for (const run of b.split(/[^A-Za-z0-9]+/)) {
      const n = normOcr(run);
      if (n.length >= MIN_OCR_NEEDLE) set.add(n);
    }
  }
  const list = [...set];
  ocrCache.set(secret, list);
  return list;
}

// ---- Decoded views of the scanned text ---------------------------------------------------
// Besides encoding the needle, the text is DECODED: browsers normalize (e.g. a URL carries ' as %27 and serialized
// HTML quotes differently), so enumerating encodings of the needle isn't enough.
function percentDecode(s, enc) {
  return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (m) => Buffer.from(m.replace(/%/g, ''), 'hex').toString(enc));
}
const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0' };
function htmlDecode(s) {
  return s.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|[a-zA-Z]{2,6});/g, (m, e) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      try {
        return String.fromCodePoint(cp);
      } catch {
        return m;
      }
    }
    return Object.hasOwn(NAMED, e.toLowerCase()) ? NAMED[e.toLowerCase()] : m;
  });
}
function jsonUnescape(s) {
  return s.replace(/\\(u[0-9a-fA-F]{4}|["\\/bfnrt])/g, (m, e) => {
    if (e[0] === 'u') return String.fromCharCode(parseInt(e.slice(1), 16));
    return { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }[e];
  });
}
export function decodedViews(hay) {
  const views = [hay];
  if (hay.includes('%')) {
    const d1 = percentDecode(hay, 'utf8');
    views.push(d1, percentDecode(hay, 'latin1'), percentDecode(hay.replace(/\+/g, ' '), 'utf8'));
    if (d1.includes('%')) views.push(percentDecode(d1, 'utf8'));
  }
  if (hay.includes('&')) {
    const h = htmlDecode(hay);
    views.push(h);
    if (h.includes('%')) views.push(percentDecode(h, 'utf8'));
  }
  if (hay.includes('\\')) views.push(jsonUnescape(hay));
  return views;
}

// ---- Scanners --------------------------------------------------------------------------

export function scanText(text, secrets, where) {
  const findings = [];
  if (text == null) return findings;
  const hay = String(text);
  if (!hay) return findings;
  const views = decodedViews(hay).map((v) => ({ v, lower: v.toLowerCase() }));
  for (const s of secrets) {
    let hit = null;
    for (const view of views) {
      for (const n of textNeedles(s)) {
        if (n.ci ? view.lower.includes(n.lower) : view.v.includes(n.v)) {
          hit = n.label + (view.v === hay ? '' : '+decoded');
          break;
        }
      }
      if (hit) break;
    }
    if (hit) findings.push({ where, secret: s.id, variant: hit });
  }
  return findings;
}

const MAX_TEXT_VIEW = 16 * 1024 * 1024;

export function scanBuffer(buf, secrets, where) {
  const findings = [];
  // Files with encoded text (%XX, HTML entities, \\uXXXX): check the decoded form too.
  if (buf.length <= MAX_TEXT_VIEW && (buf.includes(0x25) || buf.includes(0x26) || buf.includes(0x5c))) {
    const asText = buf.toString('latin1');
    for (const f of scanText(asText, secrets, where)) if (f.variant.endsWith('+decoded')) findings.push(f);
  }
  const already = new Set(findings.map((f) => f.secret));
  let lowered = null;
  for (const s of secrets) {
    if (already.has(s.id)) continue;
    for (const n of bufferNeedles(s)) {
      let hit;
      if (n.ci) {
        lowered ??= lowerAscii(buf);
        hit = lowered.indexOf(n.lower) !== -1;
      } else {
        hit = buf.indexOf(n.buf) !== -1;
      }
      if (hit) {
        findings.push({ where, secret: s.id, variant: n.label });
        break;
      }
    }
  }
  return findings;
}

const CHUNK = 32 * 1024 * 1024;

function scanFile(file, secrets, where) {
  const st = fs.statSync(file);
  if (st.size <= CHUNK) return scanBuffer(fs.readFileSync(file), secrets, where);
  // Large file: in chunks that overlap enough for any needle.
  let maxNeedle = 0;
  for (const s of secrets) for (const n of bufferNeedles(s)) maxNeedle = Math.max(maxNeedle, n.buf.length);
  const fd = fs.openSync(file, 'r');
  const found = new Map();
  try {
    const buf = Buffer.alloc(CHUNK + maxNeedle);
    let pos = 0;
    while (pos < st.size) {
      const n = fs.readSync(fd, buf, 0, buf.length, pos);
      if (n <= 0) break;
      for (const f of scanBuffer(buf.subarray(0, n), secrets, where)) found.set(f.secret, f);
      pos += CHUNK;
    }
  } finally {
    fs.closeSync(fd);
  }
  return [...found.values()];
}

// Walks a directory (without following symlinks) and scans every regular file.
export function scanDir(dir, secrets, { label = 'file' } = {}) {
  const findings = [];
  let files = 0;
  let bytes = 0;
  const images = [];
  const walk = (d) => {
    let entries;
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        walk(p);
      } else if (e.isFile()) {
        let st;
        try {
          st = fs.statSync(p);
        } catch {
          continue;
        }
        files += 1;
        bytes += st.size;
        if (/\.(png|jpe?g|webp|gif|bmp|tiff?)$/i.test(e.name)) images.push(path.relative(dir, p));
        try {
          for (const f of scanFile(p, secrets, label)) findings.push({ ...f, path: path.relative(dir, p) });
        } catch {
          // a file that vanished or couldn't be read: reported without content
          findings.push({ where: label, secret: 'unknown', variant: 'unreadable', path: path.relative(dir, p) });
        }
      }
    }
  };
  walk(dir);
  return { findings, files, bytes, images };
}

export function scanOcr(ocrText, secrets, where = 'screenshot') {
  const findings = [];
  const lines = String(ocrText || '').split(/\n+/);
  const normLines = lines.map(normOcr);
  const whole = normLines.join('');
  for (const s of secrets) {
    if (s.ocr === false) continue;
    for (const n of ocrNeedles(s)) {
      if (whole.includes(n) || normLines.some((l) => l.includes(n))) {
        findings.push({ where, secret: s.id, variant: 'ocr' });
        break;
      }
    }
  }
  return findings;
}

// A request's secrets. `otp` is single-use: it is checked in the doorman's logs and outputs, not in the browser
// (it has already been consumed and a 6-digit number would give false positives).
export function buildSecrets({ username, password, otp, usernameKind }) {
  const list = [];
  if (password) list.push({ id: 'password', value: password, ocr: true });
  if (username) list.push({ id: 'username', value: username, kind: usernameKind, ocr: true });
  if (otp) list.push({ id: 'otp', value: otp, ocr: false, onlyLogs: true });
  return list;
}

export function forBrowser(secrets) {
  return secrets.filter((s) => !s.onlyLogs);
}

export function applyPolicy(findings, { allowUsernameInPage = false } = {}) {
  return findings.filter(
    (f) => !(allowUsernameInPage && f.secret === 'username' && /^(dom|screenshot)/.test(f.where)),
  );
}
