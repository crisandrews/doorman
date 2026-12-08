// Username kinds (each site's `usernameKind`): how the username is asked for on the approval page, how the server
// validates and normalizes it, how it is typed into the site and how it is compared when read back from the field.
//
// - `attrs`: the approval page's input (the right keyboard and autofill). Its label, hint, `title` and error
//   message live in the text catalog (src/i18n.js, `fields.<kind>`), in each language.
// - `normalize(value)`: the canonical form, or null if it isn't valid. What was typed is never echoed on the page.
// - `toSite(canonical, site)`: what the doorman types into the site.
// - `matches(readBack, canonical)`: whether what ended up in the site's field is the same value, even if an input
//   mask on the site changed its format. Compared in memory: never logged or returned.
import { RUT_FORMATS, formatRut, normalizeRut } from './rut.js';

export const USERNAME_KINDS = Object.freeze(['text', 'rut', 'email', 'number']);
export const INPUT_MODES = Object.freeze(['fill', 'type']);

// Characters and length the browser lets through (loose, so a well-typed value is never blocked); the server
// checks the actual shape. Valid with the v flag, which is the one browsers use for `pattern`.
export const RUT_PATTERN = String.raw`[0-9kK.\s\-]{8,20}`;
export const NUMBER_PATTERN = String.raw`[0-9.\s\-]{1,40}`;

const NUMBER_SEPARATORS = /[\s.\-]/g;

const KINDS = {
  text: {
    attrs: { type: 'text', autocomplete: 'username' },
    normalize: (v) => {
      const t = v.trim();
      return t && t.length <= 256 ? t : null;
    },
    toSite: (c) => c,
    matches: (back, c) => back === c,
  },
  rut: {
    attrs: { type: 'text', autocomplete: 'username', pattern: RUT_PATTERN },
    normalize: normalizeRut,
    toSite: (c, site) => formatRut(c, site.rutFormat || 'dots'),
    // The same RUT, in one of the standard forms (with dots, with a hyphen or plain): a mask may change its format,
    // but not cut it, drop the K or leave extra separators (12..345.678-5).
    matches: (back, c) => {
      const b = back.trim().toUpperCase();
      return normalizeRut(b) === c && RUT_FORMATS.some((f) => formatRut(c, f) === b);
    },
  },
  email: {
    attrs: { type: 'email', inputmode: 'email', autocomplete: 'username' },
    normalize: (v) => {
      const t = v.trim();
      return t.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(t) ? t : null;
    },
    toSite: (c) => c,
    matches: (back, c) => back.trim().toLowerCase() === c.toLowerCase(),
  },
  number: {
    attrs: { type: 'text', inputmode: 'numeric', autocomplete: 'username', pattern: NUMBER_PATTERN },
    normalize: (v) => {
      const d = v.replace(NUMBER_SEPARATORS, '');
      return /^\d{1,32}$/.test(d) ? d : null;
    },
    toSite: (c) => c,
    matches: (back, c) => /^[\d\s.\-]*$/.test(back) && back.replace(NUMBER_SEPARATORS, '') === c,
  },
};

export function usernameKindOf(site) {
  return KINDS[site?.usernameKind || 'text'] || KINDS.text;
}
