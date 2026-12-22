// Approval page for the owner's phone. No JavaScript: plain forms with the right autocomplete attributes so the
// password manager fills them in.
// The texts come from the catalog (src/i18n.js) in the `ui.locale` language; this file only has structure and style.
// Protections: single-use token (only its hash is kept in memory), expiry in minutes, an HttpOnly+SameSite=Strict
// binding cookie, a CSRF token per view, Host and Origin checks, and a CSP with no scripts.
// Also: the site preview before approving, "Remember on this Mac" (src/remember.js), the SMS code link of an
// automatic sign-in and the history of remembered passwords (/history), which only opens on the phone that approved
// with "Remember" ticked (or that approved a new site).
// A new site (newSites, src/newsites.js): the page says the site isn't in the list, shows its exact address (ASCII)
// and every other address it will contact, always with the preview, asks for an explicit confirmation of the address
// and offers no "Remember" (that comes once the site is added). The history lists the added sites and forgets them.
import crypto from 'node:crypto';
import { domainToUnicode } from 'node:url';
import { htmlEscape as h, parseCookies, readBody, randomToken, sha256, safeEqual, DoormanError } from './util.js';
import { logger } from './log.js';
import { TERMINAL } from './store.js';
import { usernameKindOf } from './fields.js';
import { messagesFor } from './i18n.js';

const TOKEN_RE = '([A-Za-z0-9_-]{20,100})';
const ROUTES = [
  { re: new RegExp(`^/a/${TOKEN_RE}$`), name: 'link' },
  { re: new RegExp(`^/a/${TOKEN_RE}/status$`), name: 'status' },
  { re: new RegExp(`^/a/${TOKEN_RE}/code$`), name: 'otp' },
  { re: new RegExp(`^/a/${TOKEN_RE}/reject$`), name: 'reject' },
];
const BIND_COOKIE = 'doorman_v';
// Cookie of the phone that approved with "Remember" ticked: it opens /history. The doorman keeps only its hash.
const DEVICE_COOKIE = 'doorman_owner';
const DEVICE_VALUE = /^[A-Za-z0-9_-]{43}$/;
const SITE_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
const MAX_RENDERS = 5;
const MAX_CSRF_FAILURES = 5;
// /status answers quickly (a progress page that reloads itself) and returns earlier when something changes.
const STATUS_HOLD_MS = 2500;
// The form waits up to 4 s for the site preview if it is still being taken.
const PREVIEW_HOLD_MS = 4000;

const CSS = `
:root{color-scheme:light dark;--bg:#f3f4f6;--card:#fff;--fg:#15181d;--muted:#5b6370;--line:#e1e4e9;--field:#858d99;--input:#fff;--chip:#eceef2;
--accent:#0d6b4d;--accent-fg:#fff;--accent-soft:#e2f3eb;--danger:#b42318;--danger-soft:#fdecea;--info:#1d5bbf;--info-soft:#e7effc;
--warn:#8a4b00;--warn-soft:#fdefd3;--focus:#1d5bbf;--r:18px;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#0d0f12;--card:#171a1f;--fg:#eef0f3;--muted:#a3abb7;--line:#2a2f38;--field:#737c8a;--input:#0f1216;--chip:#262b34;
--accent:#56cfa1;--accent-fg:#05231a;--accent-soft:#123226;--danger:#ff9c8f;--danger-soft:#3a1815;--info:#8ab4ff;--info-soft:#16253f;
--warn:#f5c56b;--warn-soft:#33270e;--focus:#8ab4ff}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:17px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-font-smoothing:antialiased}
main{max-width:480px;margin:0 auto;padding:14px 16px 40px}
p{margin:0}svg{display:block;flex:none}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.bar{display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:34px;margin:0 2px 12px}
.brand{display:inline-flex;align-items:center;gap:7px;font-size:.95rem;font-weight:700;letter-spacing:.01em}
.brand svg{width:20px;height:20px;color:var(--accent)}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 11px 5px 9px;border-radius:999px;font-size:.8rem;font-weight:700;white-space:nowrap}
.pill svg{width:14px;height:14px}
.pill.tone-warn{background:var(--warn-soft);color:var(--warn)}.pill.tone-info{background:var(--info-soft);color:var(--info)}
.dot{width:8px;height:8px;margin:0 1px;border-radius:50%;background:currentColor;animation:pulse 1.2s ease-in-out infinite}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:20px;margin:12px 0}
.card>:first-child{margin-top:0}.card>:last-child{margin-bottom:0}
.eyebrow{color:var(--muted);font-size:.78rem;font-weight:700;letter-spacing:.06em;text-transform:uppercase}
.who{color:var(--muted);font-size:.98rem}.who b{color:var(--fg);font-weight:700}
h1{margin:2px 0 0;font-size:1.5rem;line-height:1.2;letter-spacing:-.01em;overflow-wrap:anywhere}
.site{font-weight:700;overflow-wrap:anywhere}
.host{display:grid;grid-template-columns:auto 1fr;column-gap:12px;align-items:center;margin-top:14px;padding:12px 14px;border-radius:14px}
.host-icon{grid-row:1/3;width:36px;height:36px;border-radius:50%;display:grid;place-items:center;background:var(--card)}
.host-icon svg{width:18px;height:18px}
.host-note{font-size:.76rem;font-weight:700;letter-spacing:.05em;text-transform:uppercase}
.host-addr{color:var(--fg);font:600 .98rem/1.3 var(--mono);word-break:break-all}
.host-verified{background:var(--accent-soft);color:var(--accent)}.host-registered{background:var(--info-soft);color:var(--info)}
.reason{margin-top:14px;padding:1px 0 1px 14px;border-left:3px solid var(--line)}
.label{color:var(--muted);font-size:.82rem;font-weight:600}
.reason-text{overflow-wrap:anywhere}
.facts{display:grid;gap:8px;margin:16px 0 0;padding-top:14px;border-top:1px solid var(--line);font-size:.88rem}
.facts div{display:grid;grid-template-columns:5.4rem 1fr;gap:10px}
.facts dt{color:var(--muted)}.facts dd{margin:0;overflow-wrap:anywhere}
.meta{color:var(--muted);font-size:.88rem;overflow-wrap:anywhere}
figure.card{margin:12px 0}
.shot{display:block;width:100%;height:auto;margin-top:12px;border:1px solid var(--line);border-radius:12px;background:#fff}
.shot+.meta,.eyebrow+.meta,.label+.meta{margin-top:10px}
label{display:block;font-weight:600;font-size:.95rem}
.field+.field{margin-top:18px}
.hint{margin-top:2px;color:var(--muted);font-size:.85rem}
input[type=text],input[type=password],input[type=email]{display:block;width:100%;min-height:54px;margin-top:8px;padding:12px 14px;font:inherit;font-size:1.06rem;
color:var(--fg);background:var(--input);border:1.5px solid var(--field);border-radius:12px;-webkit-appearance:none;appearance:none}
input[type=text]:focus,input[type=password]:focus,input[type=email]:focus{border-color:var(--focus)}
input:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
input.code{min-height:64px;font:600 1.6rem/1.2 var(--mono);letter-spacing:.28em;text-align:center}
.remember{display:flex;gap:12px;align-items:flex-start;margin-top:18px;padding:14px;border:1.5px solid var(--line);border-radius:14px;font-weight:400;font-size:1rem;cursor:pointer}
.remember:has(input:checked){border-color:var(--accent);background:var(--accent-soft)}
.remember input{flex:none;width:26px;height:26px;margin:0;accent-color:var(--accent)}
.remember b{display:block;font-weight:600}.remember .meta{display:block;margin-top:2px}
button{display:flex;align-items:center;justify-content:center;width:100%;min-height:56px;margin:0;padding:12px 18px;font:inherit;font-size:1.08rem;font-weight:700;
border:1.5px solid transparent;border-radius:14px;background:var(--accent);color:var(--accent-fg);cursor:pointer;touch-action:manipulation;
-webkit-tap-highlight-color:transparent;-webkit-appearance:none;appearance:none}
button:active{opacity:.82}
form.card button{margin-top:20px}
form.standalone{margin:12px 0}
button.secondary{min-height:52px;font-size:1rem;background:transparent;border-color:var(--field);color:var(--danger)}
button.small{width:auto;min-height:44px;padding:8px 16px;font-size:.92rem}
.error,.alert,.note-ok{padding:12px 14px;border-radius:12px;font-size:.95rem;font-weight:600}
.error,.alert{background:var(--danger-soft);color:var(--danger)}
.error{margin-bottom:16px}.alert,.note-ok{margin-top:12px}
.note-ok{background:var(--accent-soft);color:var(--accent)}
.card.notice{background:var(--info-soft);border-color:transparent}.notice p+p{margin-top:8px}
.card.notice.warn{background:var(--warn-soft)}
.flag{display:inline-flex;align-items:center;gap:6px;color:var(--warn)}.flag svg{width:16px;height:16px}
.host-new{background:var(--warn-soft);color:var(--warn)}
h1.addr{font:700 1.25rem/1.3 var(--mono);word-break:break-all}
.others{margin-top:14px}.origins{list-style:none;margin:6px 0 0;padding:0}.origins li{margin-top:4px;overflow-wrap:anywhere}
code{font-family:var(--mono);font-size:.92rem;word-break:break-all}
.footer{margin:22px 6px 0}
.list{list-style:none;margin:8px 0 0;padding:0;color:var(--muted);font-size:.88rem}
.list li{position:relative;margin-top:6px;padding-left:18px}
.list li::before{content:"";position:absolute;left:3px;top:.62em;width:6px;height:6px;border-radius:50%;background:var(--field)}
.hero{padding:28px 20px 24px;text-align:center}
.badge{width:60px;height:60px;margin:0 auto 12px;border-radius:50%;display:grid;place-items:center}
.badge svg{width:30px;height:30px}
.hero-msg{margin-top:6px}.why{margin-top:10px;font-weight:600}
.reason-code{margin-top:12px;color:var(--muted);font-size:.82rem}.reason-code code{font-family:var(--mono)}
.tone-ok .badge{background:var(--accent);color:var(--accent-fg)}.tone-ok .result-title{color:var(--accent)}
.tone-bad .badge{background:var(--danger);color:var(--card)}.tone-bad .result-title{color:var(--danger)}
.tone-neutral .badge{background:var(--chip);color:var(--fg)}
.steps{list-style:none;margin:16px 0 0;padding:0}
.steps li{position:relative;display:flex;gap:12px;align-items:flex-start;min-height:28px;padding-bottom:16px}
.steps li:last-child{padding-bottom:0}
.steps li:not(:last-child)::before{content:"";position:absolute;left:13px;top:30px;bottom:2px;width:2px;border-radius:1px;background:var(--line)}
.steps .done:not(:last-child)::before{background:var(--accent)}
.steps .icon{flex:none;width:28px;height:28px;border-radius:50%;display:grid;place-items:center}
.steps .icon svg{width:16px;height:16px}
.steps .text{padding-top:2px;overflow-wrap:anywhere}
.steps .done .icon{background:var(--accent);color:var(--accent-fg)}
.steps .current{font-weight:600}.steps .current .icon{border:3px solid var(--info-soft);border-top-color:var(--info);animation:spin .9s linear infinite}
.steps .failed{color:var(--danger);font-weight:600}.steps .failed .icon{background:var(--danger);color:var(--card)}
.steps .todo{color:var(--muted)}.steps .todo .icon{border:2px solid var(--line)}
.steps+.meta{margin-top:16px}
.remembered{margin-top:16px;padding-top:16px;border-top:1px solid var(--line)}
.remembered-head{display:flex;align-items:center;justify-content:space-between;gap:12px}
.remembered .facts{margin-top:8px;padding-top:0;border-top:0}
.all{margin-top:16px}
.history{list-style:none;margin:10px 0 0;padding:0}
.history li{padding:10px 0;border-top:1px solid var(--line);font-size:.95rem;overflow-wrap:anywhere}.history li:first-child{border-top:0}
.history .when{display:block;color:var(--muted);font-size:.8rem}
a{color:var(--info);font-weight:600;text-underline-offset:3px}
.link{display:inline-flex;align-items:center;min-height:44px}
@keyframes pulse{50%{opacity:.35}}@keyframes spin{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.dot,.steps .current .icon{animation:none}}`;

// Inline SVG icons (no external resources; the CSP doesn't allow loading anything). Presentation attributes only.
const ICONS = {
  shield: '<path d="M12 3l7 3v5.500c0 4.4-2.9 8-7 9.5-4.1-1.5-7-5.1-7-9.500V6z"/><path d="M9 12l2.2 2.200L15 10.5"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.3 3 14.7 0 18M12 3c-3 3.3-3 14.7 0 18"/>',
  check: '<path d="M5 12.500l4.5 4.500L19 7.5"/>',
  x: '<path d="M6.5 6.500l11 11M17.5 6.500l-11 11"/>',
  alert: '<path d="M12 6.500v7M12 17.500h.01"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  message: '<path d="M4 5h16v11H10l-5 4v-4H4z"/><path d="M8.5 10.500h.01M12 10.500h.01M15.5 10.500h.01"/>',
};
const icon = (name) =>
  `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${ICONS[name]}</svg>`;

function securityHeaders(nonce) {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store, max-age=0',
    Pragma: 'no-cache',
    'Referrer-Policy': 'same-origin',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=()',
    'Content-Security-Policy': `default-src 'none'; style-src 'nonce-${nonce}'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  };
}

// No autocorrect, auto-capitalization or spell check: the keyboard must not change what is typed.
const NO_AUTOCORRECT = 'autocapitalize="none" autocorrect="off" spellcheck="false"';

function attrsHtml(attrs) {
  return Object.entries(attrs)
    .map(([k, v]) => `${k}="${h(v)}"`)
    .join(' ');
}

// Step (1 to 5) where the failure is shown, by error code. If the code isn't listed, the step that was in progress.
const FAIL_STEP = {
  navigation_failed: 2,
  form_action_mismatch: 2,
  field_in_frame: 2,
  site_address_refused: 2,
  login_timeout: 3,
  login_rejected: 3,
  otp_rejected: 3,
  otp_timeout: 3,
  input_mismatch: 3,
  rejected_by_owner: 3,
  leak_detected: 4,
  no_session_cookie: 5,
  no_session_storage: 5,
  handoff_failed: 5,
  no_target_configured: 5,
  action_not_registered: 5,
};
const STEP_ICON = { done: icon('check'), current: '', failed: icon('x'), todo: '' };

// How each final result looks: [tone, icon]. Tones: ok (green), bad (red) and neutral (grey: nothing bad happened,
// but there was no sign-in either).
const FINAL_LOOK = {
  delivered: ['ok', 'check'],
  completed: ['ok', 'check'],
  blocked: ['bad', 'alert'],
  failed: ['bad', 'alert'],
  expired: ['neutral', 'clock'],
  rejected: ['neutral', 'x'],
  cancelled: ['neutral', 'x'],
};
// Previews that are not shown and announce that the sign-in will stop: rendered as an alert.
const PREVIEW_ALERT = new Set(['origin_mismatch', 'form_action_mismatch', 'field_in_frame', 'site_address_refused']);

const hostOf = (origin) => new URL(origin).hostname;

export function createApprovalHandler({ cfg, store, startLogin, publicBase, vault = null, newSites = null }) {
  const tsLogin = cfg.approval.requireTailscaleLogin;
  // Page texts in the configured language (ui.locale), with the agent's name (agent.name).
  const M = messagesFor(cfg.ui?.locale, cfg.agent?.name);
  const rememberOn = Boolean(vault && cfg.remember?.enabled);
  const secure = cfg.approval.secureCookies ? '; Secure' : '';
  const historyCsrf = new Map(); // phone hash -> CSRF of its latest history view
  const dateFmt = new Intl.DateTimeFormat(M.dateLocale, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const fmtDate = (ms) => (ms ? dateFmt.format(new Date(ms)) : '—');
  const fieldText = (site) => M.fields[site?.usernameKind || 'text'] || M.fields.text;
  const findSite = (id) => cfg.sites.get(id) || newSites?.learned.get(id) || null;
  // A new site is named by its address, not by the name the agent gave it.
  const displayName = (req) => (req.proposal ? hostOf(req.site.origin) : req.site.name);

  // ---- Page parts ----------------------------------------------------------------------------

  // `pill`: the request's state at the top right ('pending', 'working' or 'needs_otp').
  function render(res, status, { title, body, refresh, pill, headers = {} }) {
    const nonce = crypto.randomBytes(16).toString('base64');
    const pillHtml = pill
      ? `<p class="pill tone-${pill === 'working' ? 'info' : 'warn'}">${pill === 'working' ? '<span class="dot" aria-hidden="true"></span>' : icon(pill === 'pending' ? 'clock' : 'message')}${h(M.state[pill])}</p>`
      : '';
    const html = `<!doctype html><html lang="${h(M.lang)}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${refresh ? `<meta http-equiv="refresh" content="${h(refresh)}">` : ''}
<title>${h(title)}</title><style nonce="${nonce}">${CSS}</style></head>
<body><main><header class="bar"><p class="brand">${icon('shield')}${h(M.brand)}</p>${pillHtml}</header>${body}</main></body></html>`;
    res.writeHead(status, { ...securityHeaders(nonce), ...headers });
    res.end(html);
  }

  // Result card: badge, title (the page's only .result-title) and message.
  function hero({ tone, ic, title, msg, extra = '' }) {
    return `<section class="card hero tone-${tone}"><div class="badge" aria-hidden="true">${icon(ic)}</div><h1 class="result-title">${h(title)}</h1><p class="hero-msg">${h(msg)}</p>${extra}</section>`;
  }

  function simplePage(res, status, [title, message], { tone = 'bad', ic = 'alert' } = {}) {
    render(res, status, { title, body: hero({ tone, ic, title, msg: message }) });
  }

  // The reason is written by the agent: it is shown escaped and attributed to the agent, not to the doorman.
  function reasonLine(req) {
    return req.reason ? `<div class="reason"><p class="label">${h(M.reasonLabel)}</p><p class="reason-text">${h(req.reason)}</p></div>` : '';
  }

  // Where the details will be typed: the real address the login page ended up at in the preview (verified by the
  // doorman) or, without a preview, the registered site's address.
  function hostLine(req) {
    const host = req.shots?.preview?.host;
    const [cls, ic, addr, note] = host
      ? ['host-verified', 'lock', host, M.verified]
      : ['host-registered', 'globe', new URL(req.site.origin).host, req.site.source === 'learned' ? M.learnedSite : M.registered];
    return `<div class="host ${cls}"><span class="host-icon">${icon(ic)}</span><p class="host-note">${h(note)}</p><p class="host-addr">${h(addr)}</p></div>`;
  }

  // Delivery (or action), the request id's suffix and, while pending, how long until it expires.
  function factsHtml(req, { pending = false } = {}) {
    const rows = [
      req.mode === 'action' ? [M.actionLabel, M.deliveryAction(req.action)] : [M.deliveryLabel, M.deliverySession],
      [M.requestLabel, `…${req.id.slice(-6)}`],
    ];
    if (pending) rows.push([M.expiresLabel, M.expiresIn(Math.max(0, Math.ceil((req.expiresAt - Date.now()) / 60000)))]);
    return `<dl class="facts">${rows.map(([k, v]) => `<div><dt>${h(k)}</dt><dd>${h(v)}</dd></div>`).join('')}</dl>`;
  }

  // A host with international characters (punycode "xn--"): how it reads, with a warning (look-alike sites use them).
  function idnHtml(host) {
    if (!host.split('.').some((label) => label.startsWith('xn--'))) return '';
    const unicode = (domainToUnicode(host) || host).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '\uFFFD');
    return `<p class="alert">${h(M.idnNote(unicode))}</p>`;
  }

  // A new site: its exact address is the title (not the name the agent gave it), and every other address it will
  // contact is listed. If it was already added and its definition changed, the previous address too.
  function newSiteCard(req, { pending }) {
    const site = req.site;
    const host = hostOf(site.origin);
    const [before, after] = M.asksNew;
    const others = site.allowedOrigins.filter((o) => o !== site.origin);
    const othersHtml = others.length
      ? `<ul class="origins">${others.map((o) => `<li><code>${h(o)}</code>${idnHtml(hostOf(o))}</li>`).join('')}</ul>`
      : `<p class="meta">${h(M.noOtherOrigins)}</p>`;
    const prev = req.proposal.previousOrigin && req.proposal.previousOrigin !== site.origin
      ? `<div class="others"><p class="label">${h(M.previousOrigin)}</p><p><code>${h(req.proposal.previousOrigin)}</code></p></div>`
      : '';
    return `<section class="card newsite"><p class="eyebrow flag">${icon('alert')}${h(M.newSiteEyebrow)}</p>
<p class="who">${h(before)}<b>${h(M.Agent)}</b>${h(after)}</p><h1 class="site addr">${h(host)}</h1>
<p class="meta">${h(M.nameGiven)}: ${h(site.name)}</p>${idnHtml(host)}
<div class="host host-new"><span class="host-icon">${icon('globe')}</span><p class="host-note">${h(M.exactAddress)}</p><p class="host-addr">${h(site.origin)}</p></div>
<div class="others"><p class="label">${h(M.otherOrigins)}</p>${othersHtml}</div>${prev}${reasonLine(req)}
${factsHtml(req, { pending })}</section>
<section class="card notice warn"><p>${h(req.proposal.changed ? M.newSiteChanged : M.newSiteNotice)}</p></section>`;
  }

  // Who is asking, for which site and at which address.
  function siteCard(req, { pending = true } = {}) {
    if (req.proposal) return newSiteCard(req, { pending });
    const [before, after] = req.auto ? M.asksAuto : M.asks;
    return `<section class="card"><p class="who">${h(before)}<b>${h(M.Agent)}</b>${h(after)}</p><h1 class="site">${h(req.site.name)}</h1>${hostLine(req)}${reasonLine(req)}
${factsHtml(req, { pending })}</section>`;
  }

  function previewHtml(req) {
    if (!cfg.approval.preview && !req.proposal) return '';
    const p = req.shots?.preview;
    if (p?.jpeg) {
      return `<figure class="card"><figcaption class="eyebrow">${h(M.previewNow)}</figcaption><img class="shot" alt="${h(M.previewAlt(displayName(req)))}" src="data:image/jpeg;base64,${p.jpeg.toString('base64')}">
<p class="meta">${h(M.previewCaption)}</p></figure>`;
    }
    if (p?.omitted) {
      const code = M.previewOmitted[p.omitted] ? p.omitted : 'preview_failed';
      return `<section class="card"><p class="eyebrow">${h(M.previewTitle)}</p><p class="${PREVIEW_ALERT.has(code) ? 'alert' : 'meta'}">${h(M.previewOmitted[code])}</p></section>`;
    }
    return `<section class="card"><p class="eyebrow">${h(M.previewTitle)}</p><p class="meta">${h(M.previewSlow)}</p></section>`;
  }

  // Never for a new site: "Remember" comes once the owner approved it and it was added.
  function rememberAllowed(req) {
    return rememberOn && req.site.remember && !req.auto && !req.proposal;
  }

  // A password is already remembered, but this time approval is needed (daily limit, or the last automatic one failed).
  function autoSkippedNote(req) {
    const text = {
      daily_limit: M.autoSkipped.daily_limit(cfg.remember.maxAutoPerDay),
      last_auto_failed: M.autoSkipped.last_auto_failed,
    }[req.autoSkipped];
    return text ? `<section class="card notice"><p>${h(text)}</p></section>` : '';
  }

  function credentialsForm(req, token, csrf, { error = '' } = {}) {
    // The username field follows its kind (keyboard, autofill and allowed characters). The browser only filters the
    // obvious; the doorman checks the shape (and the RUT's check digit) and reports it without spending the link or
    // echoing what was typed.
    const kind = usernameKindOf(req.site);
    const text = fieldText(req.site);
    const attrs = text.title ? { ...kind.attrs, title: text.title } : kind.attrs;
    const withRemember = rememberAllowed(req);
    const remember = withRemember
      ? `\n<label class="remember" for="remember"><input id="remember" name="remember" type="checkbox" value="1"><span><b>${h(M.rememberTitle)}</b><span class="meta">${h(M.rememberText)}</span></span></label>`
      : '';
    // A new site: the owner confirms its address explicitly (the browser requires the box, and so does the doorman).
    const confirm = req.proposal
      ? `\n<label class="remember confirm" for="confirm_new_site"><input id="confirm_new_site" name="confirm_new_site" type="checkbox" value="1" required><span><b>${h(M.confirmNewSite(hostOf(req.site.origin)))}</b><span class="meta">${h(M.confirmNewSiteText)}</span></span></label>`
      : '';
    const notes = [M.ifApproveBrowser, withRemember ? M.ifApproveForgetRemember : M.ifApproveForgetOnce, ...(req.proposal ? [M.ifApproveNewSite] : []), M.ifApproveSteps];
    return `${siteCard(req)}${autoSkippedNote(req)}${previewHtml(req)}
<form method="post" action="/a/${h(token)}" class="card">
<input type="hidden" name="csrf" value="${h(csrf)}">${error ? `\n<p class="error" id="credentials-error" role="alert">${h(error)}</p>` : ''}
<div class="field"><label for="username">${h(text.label)}</label>${text.hint ? `\n<p class="hint">${h(text.hint)}</p>` : ''}
<input id="username" name="username" ${attrsHtml(attrs)} ${NO_AUTOCORRECT} maxlength="256" required></div>
<div class="field"><label for="password">${h(M.password)}</label>
<input id="password" name="password" type="password" autocomplete="current-password" ${NO_AUTOCORRECT} maxlength="256" required></div>${confirm}${remember}
<button id="approve" type="submit">${h(M.approve)}</button>
</form>
<form method="post" action="/a/${h(token)}/reject" class="standalone"><input type="hidden" name="csrf" value="${h(csrf)}">
<button id="reject" type="submit" class="secondary">${h(M.reject)}</button></form>
<section class="footer"><p class="eyebrow">${h(M.ifApprove)}</p><ul class="list">${notes.map((n) => `<li>${h(n)}</li>`).join('')}</ul></section>`;
  }

  function otpForm(req, token, csrf) {
    const why = req.auto ? `<section class="card notice"><p>${h(M.otpWhyAuto)}</p></section>` : '';
    return `${siteCard(req, { pending: false })}${why}
<form method="post" action="/a/${h(token)}/code" class="card">
<input type="hidden" name="csrf" value="${h(csrf)}">
<div class="field"><label for="otp">${h(M.otpLabel)}</label>
<p class="hint">${h(M.otpHint)}</p>
<input id="otp" name="otp" type="text" inputmode="numeric" autocomplete="one-time-code" class="code" ${NO_AUTOCORRECT} pattern="[0-9A-Za-z]{4,10}" maxlength="10" required></div>
<button id="send-code" type="submit">${h(M.otpSend)}</button>
</form>
<form method="post" action="/a/${h(token)}/reject" class="standalone"><input type="hidden" name="csrf" value="${h(csrf)}">
<button id="cancel" type="submit" class="secondary">${h(M.cancel)}</button></form>`;
  }

  function stepsHtml(req) {
    const labels = [
      req.auto ? M.stepRemembered : M.stepApproved,
      M.stepOpening(displayName(req)),
      M.stepSigningIn,
      M.stepChecking,
      req.mode === 'action' ? M.stepAction : M.stepHandoff,
    ];
    const seen = req.seen || new Set();
    const ok = req.state === 'delivered' || req.state === 'completed';
    let done = 1; // finished steps
    if (req.shots?.login || seen.has('needs_otp') || seen.has('checking')) done = 2;
    if (seen.has('checking')) done = 3;
    if (seen.has('handoff')) done = 4;
    if (ok) done = labels.length;
    const failed = TERMINAL.has(req.state) && !ok;
    const failAt = failed ? Math.min(labels.length, Math.max(FAIL_STEP[req.error?.code] || 0, done + 1)) : 0;
    const items = labels.map((label, i) => {
      const n = i + 1;
      let cls = 'todo';
      if (n <= done && (!failed || n < failAt)) cls = 'done';
      else if (failed && n === failAt) cls = 'failed';
      else if (!failed && n === done + 1) cls = 'current';
      // Each step's status is also given as (visually hidden) text for screen readers.
      return `<li class="${cls}"><span class="icon" aria-hidden="true">${STEP_ICON[cls]}</span><span class="text"><span class="vh">${h(M.stepStatus[cls])}: </span>${h(label)}</span></li>`;
    });
    return `<ol class="steps">${items.join('')}</ol>`;
  }

  // Screenshots from the browser that signs in (the preview only goes on the form).
  function shotsHtml(req) {
    let out = '';
    for (const [kind, title] of [
      ['login', M.shotLogin],
      ['failure', M.shotFail],
    ]) {
      const shot = req.shots?.[kind];
      if (!shot) continue;
      if (shot.jpeg) {
        out += `<figure class="card"><figcaption class="label">${h(title)}</figcaption><img class="shot" alt="${h(`${title} (${displayName(req)})`)}" src="data:image/jpeg;base64,${shot.jpeg.toString('base64')}"></figure>`;
      } else {
        out += `<section class="card"><p class="label">${h(title)}</p><p class="meta">${h(M.shotOmitted[shot.omitted] || M.shotUnavailable)}</p></section>`;
      }
    }
    return out;
  }

  function progressBody(req) {
    return `${siteCard(req, { pending: false })}
<section class="card"><p class="eyebrow">${h(M.progressHeading)}</p>${stepsHtml(req)}<p class="meta">${h(M.autoRefresh)}</p></section>${shotsHtml(req)}`;
  }

  // Why it failed, in plain words, when the code has a text. The code goes below, small, so it can be looked up.
  function reasonText(req, code) {
    const field = req.error?.field;
    const text = M.reasons[field ? `${code}:${field}` : code] || M.reasons[code] || '';
    return text.replaceAll('{user}', fieldText(req.site).noun);
  }

  function finalBody(req, state) {
    const known = M.final[state] ? state : 'failed';
    const [title, msg] = M.final[known];
    const [tone, ic] = FINAL_LOOK[known];
    const code = req.error?.code;
    const ok = state === 'delivered' || state === 'completed';
    // "Blocked" already says the site exposes the password: it isn't repeated as the reason.
    const why = !ok && code && !(state === 'blocked' && code === 'leak_detected') ? reasonText(req, code) : '';
    const reason = why ? `<p class="why">${h(why)}</p>` : '';
    const codeLine = code ? `<p class="reason-code">${h(M.reasonCode)}: <code>${h(code)}</code></p>` : '';
    let extra = '';
    if (ok && req.result?.learned) {
      const link = vault ? `<p><a class="link" href="/history">${h(M.learnedLink)}</a></p>` : '';
      extra = `<section class="card notice"><p><b>${h(M.learnedTitle)}</b> ${h(M.learnedText(req.site.id))}</p>${link}</section>`;
    } else if (ok && req.result?.remembered) {
      extra = `<section class="card notice"><p><b>${h(M.rememberedTitle)}</b> ${h(M.rememberedText)}</p><p><a class="link" href="/history">${h(M.rememberedLink)}</a></p></section>`;
    } else if (req.auto && req.error?.forgotten) {
      extra = `<section class="card notice"><p>${h(M.forgottenNote)}</p></section>`;
    } else if (req.auto && req.error?.fallback === 'approval') {
      extra = `<section class="card notice"><p>${h(M.fallbackNote)}</p></section>`;
    }
    return `${hero({ tone, ic, title, msg, extra: reason + codeLine })}${extra}
<section class="card"><p class="eyebrow">${h(req.auto ? M.summaryAuto : M.summaryRequest)}</p><p class="site">${h(displayName(req))}</p>${reasonLine(req)}${stepsHtml(req)}${factsHtml(req)}</section>${shotsHtml(req)}`;
  }

  // ---- Request helpers ------------------------------------------------------------------------

  function allowedHost(host) {
    const base = new URL(publicBase());
    const hosts = new Set([base.host, ...(cfg.approval.allowedHosts || [])]);
    return hosts.has(String(host || '').toLowerCase());
  }

  function deny(res, req, reason, status = 403) {
    logger.warn('approval_denied', { request_id: req?.id, reason });
    if (req) {
      req.csrfFailures += 1;
      if (req.csrfFailures >= MAX_CSRF_FAILURES) store.setState(req, 'rejected', { error: { code: 'too_many_failures' } });
    }
    simplePage(res, status, M.invalidSubmit);
  }

  function bindOf(httpReq) {
    return parseCookies(httpReq.headers.cookie).get(BIND_COOKIE) || null;
  }

  function checkPostHeaders(httpReq) {
    const origin = httpReq.headers.origin;
    const expected = new URL(publicBase()).origin;
    if (origin !== undefined && origin !== expected) return 'bad_origin';
    const sfs = httpReq.headers['sec-fetch-site'];
    if (sfs !== undefined && sfs !== 'same-origin') return 'bad_fetch_site';
    const ct = String(httpReq.headers['content-type'] || '');
    if (!ct.toLowerCase().startsWith('application/x-www-form-urlencoded')) return 'bad_content_type';
    return null;
  }

  async function readForm(httpReq) {
    const buf = await readBody(httpReq, 4096);
    return new URLSearchParams(buf.toString('utf8'));
  }

  function expireIfDue(req) {
    if (req.state === 'pending' && Date.now() > req.expiresAt) store.setState(req, 'expired', { error: { code: 'approval_expired' } });
  }

  function goneFor(res, req) {
    if (req.state === 'expired') return simplePage(res, 410, M.linkExpired, { tone: 'neutral', ic: 'clock' });
    return simplePage(res, 410, M.linkUsed, { tone: 'neutral', ic: 'lock' });
  }

  function isOwner(httpReq, req) {
    const bind = bindOf(httpReq);
    return Boolean(bind && req.ownerBindHash && safeEqual(sha256(bind), req.ownerBindHash));
  }

  // The phone that approved with "Remember" ticked (a cookie whose hash is in the vault), or null.
  function deviceOf(httpReq) {
    const v = parseCookies(httpReq.headers.cookie).get(DEVICE_COOKIE);
    if (!vault || !v || !DEVICE_VALUE.test(v)) return null;
    const hash = sha256(v);
    return vault.deviceValid(hash) ? hash : null;
  }

  function redirect(res, location, headers = {}) {
    res.writeHead(303, { ...securityHeaders('x'), ...headers, Location: location });
    res.end();
  }

  function waitPreview(req, ms) {
    if (!req.previewPending) return Promise.resolve();
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(t);
        req.events.off('shot', onShot);
        req.events.off('state', done);
        resolve();
      };
      const onShot = (kind) => {
        if (kind === 'preview') done();
      };
      const t = setTimeout(done, ms);
      req.events.on('shot', onShot);
      req.events.on('state', done);
    });
  }

  // ---- Link routes ----------------------------------------------------------------------------

  // GET /a/<token>: shows the form. It doesn't consume the link (link previews don't burn it); the first valid
  // submission does.
  async function getLink(httpReq, res, req, token) {
    expireIfDue(req);
    if (req.state !== 'pending') return goneFor(res, req);
    logger.info('approval_view', { request_id: req.id });
    await waitPreview(req, PREVIEW_HOLD_MS);
    expireIfDue(req);
    if (req.state !== 'pending') return goneFor(res, req);
    renderForm(res, req, token);
  }

  // Each view gets a new binding cookie and CSRF token and counts towards the view limit.
  function newRender(req, token, maxAgeSeconds) {
    if (req.renderCount >= MAX_RENDERS) return null;
    req.renderCount += 1;
    const bind = randomToken(32);
    const csrf = randomToken(32);
    req.renders.set(sha256(bind), csrf);
    const maxAge = Math.max(1, Math.ceil(maxAgeSeconds));
    return { csrf, cookie: `${BIND_COOKIE}=${bind}; HttpOnly; SameSite=Strict; Path=/a/${token}; Max-Age=${maxAge}${secure}` };
  }

  function renderForm(res, req, token, { status = 200, error = '' } = {}) {
    const r = newRender(req, token, (req.expiresAt - Date.now()) / 1000 + cfg.approval.otpTimeoutSeconds + 60);
    if (!r) return deny(res, req, 'too_many_views', 429);
    render(res, status, {
      title: M.approveTitle(displayName(req)),
      pill: 'pending',
      body: credentialsForm(req, token, r.csrf, { error }),
      headers: { 'Set-Cookie': r.cookie },
    });
  }

  function matchRender(req, bind, csrf) {
    if (!bind || typeof csrf !== 'string') return null;
    const bindHash = sha256(bind);
    const expected = req.renders.get(bindHash);
    if (!expected || !safeEqual(csrf, expected)) return null;
    return bindHash;
  }

  // The history cookie for the phone that is approving: the same one if it already had a valid one. The doorman keeps
  // only its hash, and only once the sign-in ends well.
  function deviceCookie(httpReq, req, headers) {
    const current = parseCookies(httpReq.headers.cookie).get(DEVICE_COOKIE);
    const reuse = current && DEVICE_VALUE.test(current) && vault.deviceValid(sha256(current));
    const secret = reuse ? current : randomToken(32);
    req.deviceHash = sha256(secret);
    if (!reuse) headers['Set-Cookie'] = `${DEVICE_COOKIE}=${secret}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${cfg.remember.deviceDays * 86400}${secure}`;
  }

  // POST /a/<token>: credentials. The first valid submission consumes the link.
  async function postLink(httpReq, res, req, token) {
    expireIfDue(req);
    if (req.state !== 'pending') return goneFor(res, req);
    const bad = checkPostHeaders(httpReq);
    if (bad) return deny(res, req, bad);
    let form;
    try {
      form = await readForm(httpReq);
    } catch (e) {
      return deny(res, req, e.code || 'bad_body', e.httpStatus || 400);
    }
    expireIfDue(req);
    if (req.state !== 'pending') return goneFor(res, req);
    const bindHash = matchRender(req, bindOf(httpReq), form.get('csrf'));
    if (!bindHash) return deny(res, req, 'csrf_mismatch');
    let username = form.get('username') || '';
    const password = form.get('password') || '';
    const wantsRemember = form.get('remember') === '1';
    const confirmed = form.get('confirm_new_site') === '1';
    form = null;
    if (!username || !password || username.length > 256 || password.length > 256) return deny(res, req, 'bad_credentials_format', 400);
    // A new site needs the owner's explicit confirmation of its address. Without it the form comes back with a
    // message: the link isn't spent and what was typed isn't echoed.
    if (req.proposal && !confirmed) {
      req.renders.delete(bindHash);
      logger.info('approval_new_site_unconfirmed', { request_id: req.id });
      return renderForm(res, req, token, { status: 422, error: M.confirmNewSiteError });
    }
    // The username is validated and normalized according to its kind (a RUT with or without dots and hyphen). If it
    // isn't valid, the form comes back with a message: the link isn't spent and what was typed isn't echoed.
    const kind = usernameKindOf(req.site);
    const normalized = kind.normalize(username);
    if (!normalized) {
      req.renders.delete(bindHash);
      logger.info('approval_bad_username', { request_id: req.id, kind: req.site.usernameKind });
      return renderForm(res, req, token, { status: 422, error: fieldText(req.site).error });
    }
    username = normalized;
    // "Remember on this Mac": encrypted right away (stored only if the sign-in ends well), and the phone gets its
    // cookie for the history page (the same one if it already had a valid one).
    const headers = {};
    if (wantsRemember && rememberAllowed(req)) {
      const blob = vault.seal(req.site.id, { username, password });
      if (blob) {
        req.rememberBlob = blob;
        deviceCookie(httpReq, req, headers);
      } else {
        logger.warn('remember_unavailable', { request_id: req.id });
      }
    } else if (req.proposal && vault) {
      // The phone that approves a new site can open the history (where the added sites are) if it signs in well.
      deviceCookie(httpReq, req, headers);
    }
    // Consume: from here on the link doesn't work for anyone else.
    req.ownerBindHash = bindHash;
    req.renders.clear();
    req.previewAbort?.abort();
    store.setState(req, 'submitted');
    logger.info('approval_submit', { request_id: req.id, remember: Boolean(req.rememberBlob) });
    startLogin(req, { username, password });
    redirect(res, `/a/${token}/status`, headers);
  }

  // Progress for whoever approved: answers quickly (at most STATUS_HOLD_MS, or earlier if the state changes or a
  // screenshot arrives) with the steps, and reloads itself every 2 s until the result or the code form.
  async function getStatus(httpReq, res, req, token) {
    if (!isOwner(httpReq, req)) return goneFor(res, req);
    const hold = Math.min(STATUS_HOLD_MS, cfg.approval.waitForStepSeconds * 1000);
    const state = await store.waitCheckpoint(req, hold, { anyChange: true });
    if (state === 'needs_otp') {
      req.otpCsrf = randomToken(32);
      // With the login screenshot: it shows which site the code will be used on.
      return render(res, 200, { title: M.otpTitle(displayName(req)), pill: 'needs_otp', body: otpForm(req, token, req.otpCsrf) + shotsHtml(req) });
    }
    if (TERMINAL.has(state)) {
      const [title] = M.final[state] || M.final.failed;
      return render(res, 200, { title, body: finalBody(req, state) });
    }
    return render(res, 200, { title: M.progressTitle, refresh: '2', pill: 'working', body: progressBody(req) });
  }

  // Automatic sign-in that asks for a code: nobody approved from a phone, so the code link works like the approval
  // link (a binding cookie and CSRF per view; the first valid submission consumes it and makes that browser the owner).
  function unboundAuto(req) {
    return req.auto && !req.ownerBindHash;
  }

  // GET /a/<token>/code
  function getOtp(httpReq, res, req, token) {
    if (unboundAuto(req)) {
      if (req.state !== 'needs_otp' || !req.otp) return goneFor(res, req);
      const r = newRender(req, token, cfg.approval.otpTimeoutSeconds + 120);
      if (!r) return deny(res, req, 'too_many_views', 429);
      logger.info('approval_view', { request_id: req.id, auto: true });
      return render(res, 200, { title: M.otpTitle(displayName(req)), pill: 'needs_otp', body: otpForm(req, token, r.csrf) + shotsHtml(req), headers: { 'Set-Cookie': r.cookie } });
    }
    if (isOwner(httpReq, req)) return redirect(res, `/a/${token}/status`);
    return goneFor(res, req);
  }

  async function postOtp(httpReq, res, req, token) {
    const viaLink = unboundAuto(req);
    if (!viaLink && !isOwner(httpReq, req)) return goneFor(res, req);
    if (req.state !== 'needs_otp' || !req.otp) return goneFor(res, req);
    const bad = checkPostHeaders(httpReq);
    if (bad) return deny(res, req, bad);
    let form;
    try {
      form = await readForm(httpReq);
    } catch (e) {
      return deny(res, req, e.code || 'bad_body', e.httpStatus || 400);
    }
    let bindHash = null;
    if (viaLink) {
      bindHash = matchRender(req, bindOf(httpReq), form.get('csrf'));
      if (!bindHash) return deny(res, req, 'csrf_mismatch');
    } else if (!req.otpCsrf || !safeEqual(form.get('csrf') || '', req.otpCsrf)) {
      return deny(res, req, 'csrf_mismatch');
    }
    const otp = (form.get('otp') || '').trim();
    form = null;
    if (!/^[0-9A-Za-z]{4,10}$/.test(otp)) return deny(res, req, 'bad_otp_format', 400);
    if (req.state !== 'needs_otp' || !req.otp) return goneFor(res, req);
    if (viaLink) {
      if (req.ownerBindHash) return goneFor(res, req);
      req.ownerBindHash = bindHash;
      req.renders.clear();
    }
    req.otpCsrf = null;
    logger.info('approval_otp', { request_id: req.id, ...(req.auto ? { auto: true } : {}) });
    req.otp.resolve(otp);
    redirect(res, `/a/${token}/status`);
  }

  async function postReject(httpReq, res, req) {
    const bad = checkPostHeaders(httpReq);
    if (bad) return deny(res, req, bad);
    let form;
    try {
      form = await readForm(httpReq);
    } catch (e) {
      return deny(res, req, e.code || 'bad_body', e.httpStatus || 400);
    }
    const csrf = form.get('csrf');
    const viaRender = (req.state === 'pending' || (req.state === 'needs_otp' && unboundAuto(req))) && matchRender(req, bindOf(httpReq), csrf);
    const viaOtp = req.state === 'needs_otp' && isOwner(httpReq, req) && req.otpCsrf && safeEqual(csrf || '', req.otpCsrf);
    if (!viaRender && !viaOtp) return TERMINAL.has(req.state) ? goneFor(res, req) : deny(res, req, 'csrf_mismatch');
    store.setState(req, 'rejected', { error: { code: 'rejected_by_owner' } });
    logger.info('approval_reject', { request_id: req.id });
    simplePage(res, 200, M.rejectedPage, { tone: 'neutral', ic: 'x' });
  }

  // ---- History of remembered passwords --------------------------------------------------------

  function siteName(id) {
    return findSite(id)?.name || id;
  }

  function eventText(e) {
    switch (e.type) {
      case 'site_proposed':
        return M.eventProposed(e.origin || '', Array.isArray(e.others) ? e.others.length : 0);
      case 'site_changed':
        return M.eventChanged(e.origin || '');
      case 'site_learned':
        return M.eventLearned;
      case 'site_not_learned':
        return M.eventNotLearned((e.code && M.reasons[e.code]) || M.final[e.state]?.[0] || e.state || '');
      case 'site_forgotten':
        return M.eventSiteForgottenBy[e.by] || M.eventForgotten;
      case 'saved':
        return M.eventSaved;
      case 'auto':
        return M.eventAuto;
      case 'auto_failed': {
        const why = e.code ? (M.reasons[e.code] || e.code).replaceAll('{user}', fieldText(findSite(e.site)).noun) : e.state;
        return M.eventAutoFailed(why);
      }
      case 'forgotten':
        return M.eventForgottenBy[e.by] || M.eventForgotten;
      default:
        return e.type;
    }
  }

  function historyPage(res, device, url) {
    const csrf = randomToken(32);
    historyCsrf.set(device, csrf);
    const sites = vault.list();
    const n = Number(url.searchParams.get('forgotten'));
    let notice = url.searchParams.has('forgotten') ? `<p class="note-ok" role="status">${h(M.forgotten(Number.isFinite(n) ? n : 0))}</p>` : '';
    let siteNotice = '';
    if (url.searchParams.has('site_forgotten')) {
      siteNotice = `<p class="note-ok" role="status">${h(url.searchParams.get('site_forgotten') === '1' ? M.siteForgotten : M.forgotten(0))}</p>`;
      notice = '';
    }
    const forgetForm = (id, label, cls) =>
      `<form method="post" action="/history/forget"${id === '*' ? ' class="all"' : ''}><input type="hidden" name="csrf" value="${h(csrf)}"><input type="hidden" name="site" value="${h(id)}"><button type="submit" class="${cls}" id="forget-${h(id === '*' ? 'all' : id)}">${h(label)}</button></form>`;
    const facts = (rows) => `<dl class="facts">${rows.map(([k, v]) => `<div><dt>${h(k)}</dt><dd>${h(v)}</dd></div>`).join('')}</dl>`;
    const rows = sites
      .map(
        (s) => `<div class="remembered"><div class="remembered-head"><p class="site">${h(siteName(s.site))}</p>${forgetForm(s.site, M.forget, 'secondary small')}</div>
${facts([
  [M.historySaved, fmtDate(s.savedAt)],
  [M.historyLastUsed, fmtDate(s.lastUsedAt)],
  [M.historyAutoLabel, `${M.historyAuto(s.autoLast24h, cfg.remember.maxAutoPerDay)}${s.lastAutoFailed ? ` · ${M.historyNextAsks}` : ''}`],
])}</div>`,
      )
      .join('');
    // The added sites (newSites), with "Forget site" for each.
    let learnedCard = '';
    if (newSites) {
      const learnedRows = newSites.learned
        .list()
        .map(
          (s) => `<div class="remembered"><div class="remembered-head"><p class="site">${h(s.name)}</p><form method="post" action="/history/forget-site"><input type="hidden" name="csrf" value="${h(csrf)}"><input type="hidden" name="site" value="${h(s.id)}"><button type="submit" class="secondary small" id="forget-site-${h(s.id)}">${h(M.forgetSite)}</button></form></div>
${facts([
  [M.exactAddress, s.origin],
  [M.learnedAdded, fmtDate(s.learnedAt)],
  [M.historyLastUsed, fmtDate(s.lastUsedAt)],
])}</div>`,
        )
        .join('');
      learnedCard = `<section class="card"><h1>${h(M.learnedHeading)}</h1>${siteNotice}
${learnedRows || `<p class="meta">${h(M.learnedEmpty)}</p>`}</section>`;
    }
    // Activity: the remembered passwords' and the added sites' (who proposed what and how it ended), newest first.
    const events = [
      ...vault.history(50),
      ...(newSites ? newSites.learned.history(50).map((e) => ({ ...e, type: `site_${e.type}` })) : []),
    ]
      .sort((a, b) => b.at - a.at)
      .slice(0, 50);
    const items = events.map((e) => `<li><span class="when">${h(fmtDate(e.at))} · ${h(siteName(e.site))}</span>${h(eventText(e))}</li>`).join('');
    render(res, 200, {
      title: M.historyPageTitle,
      body: `<section class="card"><p class="eyebrow">${h(M.historyEyebrow)}</p><h1>${h(M.historyHeading)}</h1>${notice}
${rows || `<p class="meta">${h(M.historyEmpty)}</p>`}${sites.length > 1 ? forgetForm('*', M.forgetAll, 'secondary') : ''}</section>${learnedCard}
<section class="card"><p class="eyebrow">${h(M.historyEvents)}</p>${items ? `<ol class="history">${items}</ol>` : `<p class="meta">${h(M.historyNoEvents)}</p>`}</section>
<p class="meta footer">${h(M.historyNote(cfg.remember.maxAutoPerDay))}</p>`,
    });
  }

  function getHistory(httpReq, res, url) {
    if (!vault) return simplePage(res, 404, M.unavailable, { tone: 'neutral' });
    const device = deviceOf(httpReq);
    if (!device) {
      return simplePage(res, 403, M.phoneOnly, { tone: 'neutral', ic: 'lock' });
    }
    historyPage(res, device, url);
  }

  async function postForget(httpReq, res) {
    if (!vault) return simplePage(res, 404, M.unavailable, { tone: 'neutral' });
    const device = deviceOf(httpReq);
    if (!device) return simplePage(res, 403, M.phoneOnly, { tone: 'neutral', ic: 'lock' });
    const bad = checkPostHeaders(httpReq);
    if (bad) return deny(res, null, bad);
    let form;
    try {
      form = await readForm(httpReq);
    } catch (e) {
      return deny(res, null, e.code || 'bad_body', e.httpStatus || 400);
    }
    const expected = historyCsrf.get(device);
    if (!expected || !safeEqual(form.get('csrf') || '', expected)) return deny(res, null, 'csrf_mismatch');
    historyCsrf.delete(device);
    const site = form.get('site') || '';
    let n = 0;
    if (site === '*') n = vault.forgetAll('owner').length;
    else if (SITE_ID.test(site) && vault.forget(site, 'owner')) n = 1;
    logger.info('remember_forget_owner', { site: site === '*' ? 'all' : SITE_ID.test(site) ? site : 'invalid', forgotten: n });
    redirect(res, `/history?forgotten=${n}`);
  }

  // "Forget site" from the history: the added site leaves the list, with its remembered password.
  async function postForgetSite(httpReq, res) {
    if (!vault || !newSites) return simplePage(res, 404, M.unavailable, { tone: 'neutral' });
    const device = deviceOf(httpReq);
    if (!device) return simplePage(res, 403, M.phoneOnly, { tone: 'neutral', ic: 'lock' });
    const bad = checkPostHeaders(httpReq);
    if (bad) return deny(res, null, bad);
    let form;
    try {
      form = await readForm(httpReq);
    } catch (e) {
      return deny(res, null, e.code || 'bad_body', e.httpStatus || 400);
    }
    const expected = historyCsrf.get(device);
    if (!expected || !safeEqual(form.get('csrf') || '', expected)) return deny(res, null, 'csrf_mismatch');
    historyCsrf.delete(device);
    const site = form.get('site') || '';
    const valid = SITE_ID.test(site);
    let n = 0;
    if (valid && !store.active().some((r) => r.site.id === site) && newSites.learned.forget(site, 'owner')) {
      n = 1;
      vault.forget(site, 'site_forgotten');
    }
    logger.info('learned_site_forgotten', { site: valid ? site : 'invalid', by: 'owner', forgotten: n });
    redirect(res, `/history?site_forgotten=${n}`);
  }

  return async function handle(httpReq, res) {
    let route = 'none';
    try {
      if (!allowedHost(httpReq.headers.host)) {
        route = 'bad_host';
        logger.warn('approval_denied', { reason: 'bad_host' });
        return simplePage(res, 421, M.badHost);
      }
      if (tsLogin && httpReq.headers['tailscale-user-login'] !== tsLogin) {
        route = 'bad_tailscale_user';
        logger.warn('approval_denied', { reason: 'bad_tailscale_user' });
        return simplePage(res, 403, M.unauthorized, { ic: 'lock' });
      }
      const url = new URL(httpReq.url, 'http://x');
      const method = httpReq.method;
      if (url.pathname === '/history') {
        route = 'history';
        if (method === 'GET') return getHistory(httpReq, res, url);
        return simplePage(res, 405, M.methodNotAllowed);
      }
      if (url.pathname === '/history/forget') {
        route = 'history_forget';
        if (method === 'POST') return await postForget(httpReq, res);
        return simplePage(res, 405, M.methodNotAllowed);
      }
      if (url.pathname === '/history/forget-site') {
        route = 'history_forget_site';
        if (method === 'POST') return await postForgetSite(httpReq, res);
        return simplePage(res, 405, M.methodNotAllowed);
      }
      let match = null;
      for (const r of ROUTES) {
        const m = r.re.exec(url.pathname);
        if (m) {
          match = { name: r.name, token: m[1] };
          break;
        }
      }
      if (!match) {
        route = 'not_found';
        return simplePage(res, 404, M.notFound, { tone: 'neutral' });
      }
      route = match.name;
      const req = store.findByToken(match.token);
      if (!req) {
        logger.warn('approval_denied', { reason: 'unknown_token' });
        return simplePage(res, 404, M.badLink, { tone: 'neutral' });
      }
      if (match.name === 'link' && method === 'GET') return await getLink(httpReq, res, req, match.token);
      if (match.name === 'link' && method === 'POST') return await postLink(httpReq, res, req, match.token);
      if (match.name === 'status' && method === 'GET') return await getStatus(httpReq, res, req, match.token);
      if (match.name === 'otp' && method === 'GET') return getOtp(httpReq, res, req, match.token);
      if (match.name === 'otp' && method === 'POST') return await postOtp(httpReq, res, req, match.token);
      if (match.name === 'reject' && method === 'POST') return await postReject(httpReq, res, req, match.token);
      return simplePage(res, 405, M.methodNotAllowed);
    } catch (err) {
      logger.error('approval_error', { route, err: err instanceof DoormanError ? err : { name: err?.name } });
      if (!res.headersSent) simplePage(res, 500, M.internalError);
      else res.end();
    }
  };
}
