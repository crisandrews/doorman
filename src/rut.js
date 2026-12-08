// Chilean RUT (national ID number). It can be typed any way (with or without dots, hyphen or spaces; k or K): the
// doorman normalizes it, checks the check digit (modulo 11) before starting and types it in the format each site
// expects (rutFormat). The formats are the same ones the leak detector looks for (rutForms).
export const RUT_FORMATS = Object.freeze(['dots', 'hyphen', 'plain']);

export function rutCheckDigit(body) {
  let sum = 0;
  let mul = 2;
  for (let i = body.length - 1; i >= 0; i--) {
    sum += (body.charCodeAt(i) - 48) * mul;
    mul = mul === 7 ? 2 : mul + 1;
  }
  const r = 11 - (sum % 11);
  return r === 11 ? '0' : r === 10 ? 'K' : String(r);
}

// Compact RUT (a body of 7 or 8 digits without leading zeros + the check digit, uppercase K), or null if it isn't
// valid. Accepts dots and spaces anywhere and a hyphen only before the check digit.
export function normalizeRut(value) {
  if (typeof value !== 'string' || value.length > 32) return null;
  const m = /^(\d+)-?([0-9kK])$/.exec(value.replace(/[.\s]/g, ''));
  if (!m) return null;
  const body = m[1].replace(/^0+/, '');
  if (!/^\d{7,8}$/.test(body)) return null;
  const dv = m[2].toUpperCase();
  return rutCheckDigit(body) === dv ? body + dv : null;
}

// 'dots' → 12.345.678-5 · 'hyphen' → 12345678-5 · 'plain' → 123456785. null if the RUT isn't valid.
export function formatRut(value, format = 'dots') {
  if (!RUT_FORMATS.includes(format)) throw new Error(`unknown RUT format: ${format}`);
  const c = normalizeRut(value);
  if (!c) return null;
  const body = c.slice(0, -1);
  const dv = c.slice(-1);
  if (format === 'plain') return c;
  if (format === 'hyphen') return `${body}-${dv}`;
  return `${body.replace(/\B(?=(\d{3})+(?!\d))/g, '.')}-${dv}`;
}
