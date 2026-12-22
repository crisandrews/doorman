# Doorman

**Doorman** is a local credential broker for AI agents on macOS. It lets an agent use signed-in
sessions on websites **without ever seeing the password**.

![How Doorman works: the agent asks for a sign-in, you approve on your phone, Doorman signs in with its own browser, checks for leaks and hands over only the session cookies](docs/how-it-works.jpg)

The agent asks for a sign-in to a registered site. The owner approves it from a link on their
phone, where their password manager fills in the username and password. The doorman then signs in
with its own headless Chrome, checks that the password didn't leak anywhere, and only then hands
the session cookies to the agent's Chrome.

Optionally, the owner can tick **"Remember on this Mac"** when approving. The password is then
stored encrypted inside the doorman, and later sign-ins to that site happen on their own, without
approval, within a daily cap and with a history that only the owner can open. The agent never
sees that password either.

Also optional: **new sites approved from the phone**. The agent proposes a site that isn't in the
list, the approval page shows it as new with its exact address, and if the owner confirms it and the
sign-in ends well, the doorman adds it to its own list. No configuration change or `sudo` per site.
See [docs/new-sites.md](docs/new-sites.md).

## Threat model

- **The agent is not trusted with credentials.** It may be confused, prompt-injected or
  compromised. It only ever handles a site id, a one-time approval link and the resulting session.
  It never receives a username or a password, neither the ones the owner types nor remembered ones.
- **The owner approves every sign-in** on a page served by the doorman and opened on their phone.
  The only exception is a site where the owner opted in to remembered logins (see
  [Remembered logins](#remembered-logins)). Those automatic sign-ins are capped per day, the agent
  is expected to report each one, and they are recorded in a history the agent cannot erase.
- **Registered sites only.** The agent names a site by id, never by URL. The doorman types
  credentials only into the exact origin registered for that site and blocks every request to any
  other origin while it signs in. With `newSites.enabled` (off by default), the agent may also
  propose a site definition: it is the only place an address comes from the agent, the owner sees
  that address on the phone and confirms it explicitly, and public-address checks and a pinned
  browser apply (see [New sites](#new-sites)). Only a sign-in that ends well adds it to the list.
- **Separate macOS users in production.** The service runs as a hidden user (`_doorman`), from
  root-owned code and a root-owned runtime, with data only that user can read. The agent runs as
  another user and cannot read the doorman's files or drive its browser. In development everything
  runs as one user, so there is no real isolation.
- **Loopback and tailnet only.** Both HTTP servers bind to 127.0.0.1. In production the approval
  page is published to the tailnet with `tailscale serve` (never Funnel), and the doorman can
  require the Tailscale login of the owner's phone.

Out of scope (see [Limitations](#limitations)): root and the service account itself (the vault key
is on the same disk), what the agent does with a session once it has it, and sites that detect
headless Chrome or show a captcha.

## How approval works

```
Agent ──POST /v1/login_request {site, reason}──▶ DOORMAN (local API, Bearer token)
   │                                              │ remembered password within the daily cap? → signs in by itself (auto: true)
   │                                              │ otherwise: creates a single-use link (expires in minutes) and opens
   │                                              │ the site's login page for the preview (typing nothing)
   │◀──── approval_url ───────────────────────────┘
   │ sends it to the owner (over chat)
   ▼
Owner's phone ──(production: Tailscale)──▶ the doorman's approval page
   Shows who is asking, the site, the address its login page ended up at, the reason and a screenshot
   of that login page as it is right now. The password manager fills in username + password
   (autocomplete=username/current-password). If the username is a RUT (the Chilean national ID
   number), it can go with or without dots and hyphen: the doorman checks the check digit before
   using up the link. Optional: "Remember on this Mac"
   │ POST (CSRF + binding cookie + Origin) → the link is consumed
   ▼
DOORMAN: its own headless Chrome, controlled over a pipe (no debugging port)
   1. opens ONLY the registered origin; if it redirects to another origin or the form submits to
      another origin → aborts without typing. Before typing it takes a screenshot (in memory,
      checked by OCR), and the approval page shows the steps (✓ ⏳ ✗), reloading every 2 s
   2. types the username (in the site's format) and the password and reads them back: if the site
      changed them, it retries once, otherwise it fails without submitting (`input_mismatch`); if
      the site asks for an SMS code, the approval page shows a field for it (autocomplete=one-time-code)
   3. leak check: DOM (HTML, text, hidden elements, inputs, pseudo-elements, shadow DOM), URL and
      history, localStorage, sessionStorage, IndexedDB, cookies, screenshot (in-memory OCR with
      Vision), exfiltration attempts, and the doorman's own logs and files
   4. clean → injects ONLY the registered session cookies over CDP into the target Chrome
      (plan B: runs a registered action and returns only its result)
   ▼
The agent opens landing_url in its Chrome: it is signed in. It never saw the password.
```

**The link.** A 256-bit token; the doorman keeps only its SHA-256, in memory. It expires in minutes
(`approval.ttlSeconds`). The first valid submission consumes it; opening it (GET) does not, so a
chat app's link preview can't burn it.

**Before approving**, the page shows who is asking (`agent.name`), the site, the address where its
login page ended up ("verified address") and the reason, if the agent sent one (optional, one line,
up to 140 characters, no control characters, shown escaped). Below that is a **preview**: when the
request is created, the doorman's Chrome opens the site's login page with the same network filter
as the real sign-in, types nothing, and takes a screenshot cropped to the form. If the site leads
to another origin or the form submits elsewhere, a red warning replaces the screenshot. The page
waits at most 4 s for the preview; if it isn't ready, it shows the registered site and says so. If
the owner approves first, the preview is cancelled. The preview is not OCR-checked: nothing has been
typed yet.

**After approving**, the page shows the sign-in steps in color, the reason for a failure in plain
words (with the short error code below it) and up to two screenshots: the site before anything was
typed and, if it failed, where it stopped. Dark mode follows the phone. The screenshots are
in-memory JPEGs that only go to the approval page (which requires the binding cookie), never to
disk, the logs, the API or error messages, and they are dropped with the request. They go through
OCR first: if the password or the username shows up (unless the site sets `allowUsernameInPage`),
they are not shown and the page says why.

**SMS codes.** If the site asks for a one-time code, the approval page shows a code field
(`autocomplete=one-time-code`) and the doorman types the code into the site. For an automatic
sign-in, nobody is on the approval page: the agent receives `otp_url`, a link it sends to the owner
so they can type the code. That link works once, and the first browser that opens it is bound to it.

**A new site** (with `newSites.enabled`). Instead of a site id, the agent sends a site definition
(`new_site`). The page then says **New site**: the title is the exact address in ASCII (punycode
shown as such, with how it reads below and a warning), followed by the name the agent gave it, every
other address the sign-in will contact and the preview, which is always shown. The owner must tick
"I checked it: `<host>` is the right site"; without it the form comes back (422) and the link isn't
used up. There is no "Remember" box yet. If the sign-in ends well, the site is added and the final
page says so; later requests use its id and get the ordinary page.

## Security properties

- **Registered sites only.** The agent passes an id (`fake-bank`), never a URL. A URL, a look-alike
  domain or an unknown id → `404 site_not_registered`. The one exception is a new-site proposal,
  which is off by default.
- **Fixed origin.** Before typing, the doorman checks that the page and the form's `action` (and the
  button's `formaction`) belong to the registered origin. Every network request to another origin
  is blocked (`context.route` + `routeWebSocket`). If a blocked request carried the password, the
  session is not delivered (`exfil_attempt`).
- **Its own, ephemeral Chrome.** A separate process, a temporary profile inside `dataDir/tmp`, an
  off-the-record context (Chrome stores no form data, history, cache or cookies on disk) and control
  over `--remote-debugging-pipe`. Crash reporting, sync and background networking are off. It does
  not hide that it is automated (`navigator.webdriver` stays true). The file scan confirms nothing
  is left on disk.
- **Approval page hardening.** A binding cookie (`doorman_v`, `HttpOnly; SameSite=Strict`) plus a
  CSRF token per page view. If the browser sends `Origin` or `Sec-Fetch-Site`, they must be its own
  (`same-origin`); an allowed `Host` and an `application/x-www-form-urlencoded` body are required
  too. On the fifth invalid submission the request is rejected. The page has no JavaScript and is
  served with CSP `default-src 'none'` (plus a nonce'd style and `img-src data:` for the embedded
  screenshots), `no-store`, `X-Frame-Options: DENY` and `Referrer-Policy: same-origin` (with
  `no-referrer`, same-origin POSTs would arrive with `Origin: null`).
- **Checked fields.** The username is validated by kind on the approval page (a RUT with its check
  digit) and typed the way the site expects it. After typing, the doorman reads the field back and
  compares in memory (it never logs or returns the value): if a site's input mask changed it, it
  clears the field and types it once more in the other mode (`fill` or `type`), and if it still
  differs it fails with `input_mismatch` without submitting anything. For the password it compares
  only the length, so its value never leaves the browser. A truncated password therefore never
  counts as a failed attempt on the site.
- **Logs without secrets.** Only ids, states and codes. The logger also knows the active secrets
  and their encodings: if a line contains one, the line is replaced by `log_suppressed`. At startup
  the doorman clears `DEBUG`, `DEBUG_FILE`, `PWDEBUG` and similar variables: with `DEBUG=pw:*`,
  Playwright prints what it types.
- **Minimal hand-over.** Only the cookies listed in `sessionCookies`, each only from its host (the
  site's, or one of `allowedOrigins`, such as an identity provider's domain), keeping
  `HttpOnly`/`Secure`/`SameSite`. Pre-authentication cookies, device cookies, CSRF tokens and
  analytics are not handed over. If the session is a token in `localStorage` (single-page apps),
  the doorman hands over only the keys in `sessionLocalStorage`, only for their exact origin: it
  opens its own tab in the target Chrome, answers the navigation with a response fabricated by CDP
  (no network, none of the site's JavaScript), writes with `DOMStorage`, verifies and closes the
  tab. Values are never logged or printed, only names.

### New sites

Off by default (`newSites.enabled`). On top of everything above, a proposed or learned site gets:

- **Its address checked by the owner.** The approval page puts the exact origin first, lists every
  other origin and requires an explicit confirmation, checked on the server too.
- **Public addresses only.** https on the default port and a DNS name: no IP literals, `localhost`,
  single-label names, special-use or private suffixes (`.local`, `.internal`, `.lan`, `.ts.net`…) or
  the doorman's own host. Every host must resolve only to public addresses: checked when the
  request arrives, before the doorman's Chrome starts and right before typing.
- **A pinned browser.** The doorman's Chrome maps each host to the address it just checked
  (`--host-resolver-rules`) and can't resolve any other name, so a redirect to another host reaches
  nothing (not even the GET the network filter can't intercept).
- **A strict definition.** The configuration's own validator, only its keys, plain CSS selectors
  (no Playwright engines or `>>`), a one-line name and at most 8 other origins.
- **Registered sites first.** A proposal can't reuse a registered id or origin; a learned site that
  collides with one added later is ignored.
- **Approval again on any change.** A learned definition that changes is a new-site request again;
  if the owner doesn't approve it, the saved one stays.
- **A daily cap and a history** of who proposed what and how it ended, in `learned.json` and the
  log. "Remember" only once the site is learned; learning a site forgets any password remembered
  under its id.

Learned sites live in `dataDir/sites/learned.json` (700/600, owned by the service user), never in the
configuration. The owner forgets one from `/history` ("Forget site") and the agent with
`POST /v1/sites/<id>/forget_site`. Details: [docs/new-sites.md](docs/new-sites.md).

## Remembered logins

"Remember on this Mac" is opt-in at three levels: the configuration (`remember.enabled`, off by
default), the site (`"remember": false` opts it out) and the owner, who ticks the box when approving.

- **What is stored and when.** With the box ticked, the username and password are encrypted at
  approval time (AES-256-GCM, a random IV and the site id as associated data, so a blob for one site
  is useless for another). They are kept only if that sign-in ends well.
- **Where.** `dataDir/remembered/vault.json` (the encrypted data plus dates and usage, no secrets)
  and `dataDir/remembered/key` (32 random bytes), in a directory with mode 700 and files with mode
  600, owned by the service user. Both are written atomically.
- **Who it protects against.** The agent runs as another macOS user and cannot read the directory.
  Root or the service account can decrypt it, because the key is on the same disk: it does not
  protect against a Mac compromised at the administrator level. Nothing goes to the cloud or the
  keychain.
- **Automatic sign-in.** With a remembered password, `login_request` creates no link: it answers
  `auto: true` and the doorman signs in by itself, with the same leak checks and the same hand-over.
  The agent must tell the owner every time; the doorman's history is a separate record.
- **Rules.**
  - Cap: `remember.maxAutoPerDay` automatic sign-ins per site in 24 hours (10 by default). Past the
    cap, approval is requested (`auto_skipped: "daily_limit"`).
  - If an automatic sign-in fails, the request ends with `error.fallback: "approval"`: the agent asks
    again and this time gets a link. Later requests also ask for approval until a sign-in ends well
    (`auto_skipped: "last_auto_failed"`).
  - If the site rejects the remembered password (`login_rejected`) or exposes the password or the
    username (`leak_detected`), the doorman forgets it (`error.forgotten: true`).
  - If the site asks for an SMS code, the agent gets `otp_url` (see above).
  - If the encrypted data can't be opened (lost key or tampered file), the entry is forgotten and
    approval is requested (`auto_skipped: "unreadable"`).
- **History and "Forget".** `/history`, at the same address as the approval page, lists the
  remembered passwords (when each was saved, the last sign-in, how many automatic ones in 24 hours)
  and the latest events, without any credentials. It opens only on a phone that approved with the
  box ticked, through its own cookie (`doorman_owner`, `HttpOnly; SameSite=Strict`, valid for
  `remember.deviceDays` days). The doorman keeps only its SHA-256, for up to 5 phones. "Forget"
  (with CSRF) deletes a site's password, and "Forget all" deletes every one. The agent can also
  forget one: `POST /v1/sites/<id>/forget`. Uninstalling deletes everything.

## Requirements

- macOS. The production installer pins Node for Apple Silicon (arm64).
- Node.js 22 or later.
- Google Chrome in `/Applications`.
- Xcode Command Line Tools (`swiftc`), to build the Vision OCR helper.
- `playwright-core` 1.63.0 (`npm ci`), or a copy pointed to by `DOORMAN_PLAYWRIGHT_CORE`.
- For production: Tailscale on the Mac and on the phone, with HTTPS certificates enabled in the
  tailnet, and `/usr/bin/jq` (it ships with macOS 15 and later).

## Development

```bash
npm ci            # installs playwright-core
npm run build     # compiles the OCR helper into build/ocr-vision
npm test          # builds the OCR helper if needed and runs every suite (several minutes)
# with another Chrome, for example the production copy:
DOORMAN_CHROME="/opt/doorman/runtime/Google Chrome.app/Contents/MacOS/Google Chrome" npm test
```

To run the service by hand, write a configuration (see [Configuration](#configuration)), check it
and start it with an agent token of at least 32 characters:

```bash
node scripts/validate-config.js path/to/config.json
DOORMAN_CONFIG=path/to/config.json DOORMAN_AGENT_TOKEN=<token> npm start
```

Without `approval.publicBaseUrl`, the approval page is `http://127.0.0.1:8712`. Keep real
configurations as `config/*.local.json`: git ignores them.

The `07-new-sites` suite starts the doorman with `DOORMAN_TEST_ALLOW_LOOPBACK_SITES=1`, which lets
new sites use the fake site on loopback. Never set it outside the tests: it is logged as a warning.

### Tests

The suites run one at a time (`--test-concurrency=1`); don't start two runs at once. They bring up
everything on random loopback ports: the fake site, a look-alike site (`localhost`, a different
origin), their own **target Chrome** standing in for the agent's (random port, temporary profile;
the harness refuses port 19222), the doorman as a child process (to capture stdout and stderr) and a
"phone" (HTTP and a real Chrome). When they finish they close everything and delete the temporary
files. The canary credentials are random on every run: a RUT with a valid check digit and a
password containing `& = + % < " ' # ñ`. They are never written to disk or printed; failing
assertions say where the canary appeared, never its value.

| File | What it shows |
|---|---|
| `01-unit` | The detector finds the raw password and its forms in URLs (also normalized, `%27`), forms, serialized HTML, numeric entities, JSON `\uXXXX`, base64 in all 3 alignments (UTF-8 and Latin-1), hex, UTF-16LE and RUTs with or without dots, with no false positives on random noise. The OCR matcher tolerates confusable characters. The logger suppresses secrets. The configuration rejects http outside loopback, public binds, the agent Chrome's port and unreplaced placeholders, and validates `agent.name`, `approval.preview`, `browser.locale`, `remember.*` and per-site `remember`. RUTs: any input format is accepted, the check digit is verified and every format the doorman types is one the detector looks for. Username kinds: normalization and read-back. **Vault:** per-site encryption (another site or tampered data won't open), 700/600, no canary on disk, survives a restart; the 24-hour cap; approval after a failed automatic sign-in; what is saved, forgotten or sent to approval depending on how each sign-in ended; a damaged file or an invalid key neither crashes the service nor gets overwritten |
| `02-approval` | Bearer token and Host checks on the API. Unregistered sites, URLs and the look-alike are refused. The form has the right `autocomplete` and no "Remember" box when the feature is off. **Preview:** the form shows the site's login page (checked by OCR) and the verified address without sending anything to the site; a site that leads to another origin gets a warning and no screenshot; with a slow site the form waits at most ~4 s. CSRF, binding cookie, Origin (`evil` and `null`), Content-Type and Host are enforced. **Expired link → 410** (GET and POST). **Reused link → 410** (same browser, another browser, an old form), with exactly one sign-in on the site. A link preview doesn't burn the link. Rejecting from the phone. The temporary profile is deleted. **Invalid RUT → 422** with a fresh form, without using up the link, without echoing what was typed and without reaching the site; the same RUT without dots or hyphen gets in. The progress page answers in under 4 s with the steps and finally shows the login screenshot (OCR: it is the site and has no canary); the API carries no screenshots. `reason` is escaped and 400 unless it is a single line of up to 140 characters. A site with an email username: a `type=email`/`inputmode=email` field, and an invalid address → 422 without using up the link. With `newSites` off, a proposed site → `403 new_sites_disabled` |
| `03-e2e` | **Sign-in with an SMS step** (a real browser on the phone, `one-time-code`) and without one. While it waits for the code, the doorman's Chrome uses a pipe, with no `--remote-debugging-port` and no listening TCP sockets (`lsof`). The target Chrome receives **only** the session cookie (`HttpOnly`) and reaches the protected page. The canary does not appear in the target's DOM, text, inputs, localStorage, sessionStorage, URL, cookies or OCR'd screenshot, with a positive control proving the OCR detects it when it is on screen. Wrong password → nothing delivered. Plan B returns the result without cookies. No trace of the canary or the SMS code in stdout, stderr, the log or the API and approval responses, **with `DEBUG=pw:*` set**, nor in any doorman file, including copies of the live profile, nor screenshots on disk, nor in the target Chrome's profile or output. **Screenshots:** steps and login screenshot on the phone without the canary; wrong password → a ✗ step, the reason and a screenshot of where it stopped; a sign-in that doesn't finish → that screenshot is withheld because the RUT is visible. **Strict RUT fields** and **read-back** against site input masks; fields that truncate the RUT or the password → `input_mismatch` without sending anything to the site |
| `04-attacks` | **Look-alike page** via redirect → `origin_mismatch` without typing. A form that submits to another origin → `form_action_mismatch`. A script that exfiltrates (beacon, fetch, image, WebSocket) → blocked and the session is not delivered. Sites leaking into hidden DOM, the URL, localStorage (base64), sessionStorage, a cookie and a **canvas** (visible only in the screenshot) → `blocked` and zero cookies in the target |
| `05-storage` | A session in `localStorage` (a single-page app with a Bearer token): only the registered key reaches the target Chrome and the app gets in without a cookie. The token does not appear in stdout, stderr, the log, the API, the approval page or the doorman's files. `sessionLocalStorage` validation |
| `06-remember` | Without ticking "Remember" nothing is stored. Ticked: stored encrypted (700/600, no canary) and the phone gets the history cookie. **Automatic sign-in:** no link, the session arrives and the agent never sees the password. The history opens only with the phone's cookie (403 without it or with a forged one, 421 with a foreign Host) and still works after a restart. **Daily cap** (`auto_skipped`). **Changed password:** the site rejects it only once, the doorman forgets it and asks for approval again. **SMS code during an automatic sign-in:** `otp_url`, another browser → 403, the code goes through and the link can't be used twice. "Forget" from the history page (CSRF) and from the API. An opted-out site: no checkbox, and `remember=1` is ignored. Neither the canary nor any link in outputs, responses or files; the vault holds nothing in the clear |
| `07-new-sites` | **Addresses:** https, default port, IP literals in any notation, local and special-use names, the doorman's own host, and DNS answers that include a private, shared, loopback or link-local address (IPv4 inside IPv6 too), unresolvable or slow names. The pinning rules. **Definitions:** unknown keys, Playwright engines and `>>` in selectors, the name, at most 8 origins, default autocomplete selectors, a stable hash. Registered ids and origins win; the learned list survives a restart (700/600), the 24-hour cap, history, forget, a damaged file. **With the service:** refusals over the API; the approval page (New site, exact address, other addresses, preview, required confirmation, no "Remember"); without the confirmation → 422 and the link isn't used up; approved → only the listed cookie arrives and the site is added; later by id with an ordinary page; a changed definition asks again and, rejected, the saved one stays; a new site that redirects to another host reaches nothing there (pinned Chrome); history and "Forget site" from the phone (CSRF, cookie) and from the API; the daily cap; no canary in outputs, responses or files |

Known intermittent failures, unrelated to the doorman's code:

- **OCR and the canary.** Now and then the OCR misreads the random canary, and the positive control
  and the `canvas` leak test fail. See [Limitations](#limitations).
- **Temporary profile.** Now and then Chrome's temporary profile is still there at shutdown
  (`02-approval`); Playwright ignores the error when deleting it.

In both cases, run the suite again.

## Production install

The production setup runs the doorman as a hidden service user on the same Mac as the agent, with
the approval page reachable only from the tailnet.

1. **Prepare the repo** as the admin account the agent runs under (never as root): `npm ci` and
   `npm run build`. Copy `config/doorman.production.example.json` to
   `config/doorman.production.local.json` (git ignores it), replace the `<...>` placeholders and
   register your sites (see [Configuration](#configuration)). Check the selectors on the real site
   by hand. Never put passwords in the configuration.
2. **Install:** `/bin/bash scripts/install-production.sh --check` shows what it would do, without
   sudo and without changing anything. Then run `sudo /bin/bash scripts/install-production.sh`. It
   can be repeated: it refreshes the code, runtime and configuration and reloads the service. It:
   - creates `_doorman` (UID 400–499, no shell, no password, hidden);
   - installs the code in `/opt/doorman/app` and a **runtime of its own** in `/opt/doorman/runtime`,
     all owned by root: the official Node.js build (pinned version, SHA-256 and signature verified)
     and a copy of Google Chrome (Google's signature verified). This is needed because Homebrew's
     node and `/Applications/Google Chrome.app` belong to the agent's user, who could change them;
   - creates the data directory in `/var/doorman` (remembered passwords included) and the logs in
     `/Library/Logs/Doorman`, both owned by `_doorman` with mode 700;
   - generates the agent token in `/opt/doorman/agent-token` and a copy for the agent in
     `~/.config/doorman/agent-token` (600). The copy is written as that user, and the token is never
     printed;
   - installs the configuration as `/opt/doorman/config.json` (root:_doorman 640) and validates it as
     the service:
     `sudo -u _doorman env DOORMAN_CONFIG=/opt/doorman/config.json /opt/doorman/runtime/node/bin/node /opt/doorman/app/scripts/validate-config.js`;
   - **tests headless Chrome + OCR as a temporary LaunchDaemon of `_doorman`**, without a GUI
     session. Only if that passes does it load `io.github.crisandrews.doorman` and check it with
     `launchctl print`;
   - runs `tailscale serve --bg --https=<port> http://127.0.0.1:<approval port>` (tailnet only,
     never Funnel) and tests the public URL from the Mac.
3. **Tailnet policy:** allow the doorman's port on this Mac only from the owner's phone. With a real
   request from the phone, check that `Host` and `Tailscale-User-Login`
   (`approval.requireTailscaleLogin`) arrive as expected.
4. **Password manager:** add the doorman's URL to each registered site's item, with autofill
   restricted to that exact host. Check that it fills in the form and that the phone offers the SMS
   code (`one-time-code`). With `newSites.enabled`, do the same for each site you approve from the
   phone.
5. **The agent:** give it a `login_request(site, reason)` tool that uses `scripts/agent-client.js`
   and the token. It sends `approval_url` to the owner, waits for `delivered` and opens
   `landing_url`. For an automatic sign-in it tells the owner and, if `otp_url` shows up, sends it.
   With `newSites.enabled`, it can also propose a site the owner asked for (`propose`).
6. **Leak tests in production** (recommended): look for a canary in transcripts, the clipboard and
   screenshots, and try attacks from the agent's account: CDP against the doorman's Chrome, `lldb`,
   `screencapture`, reading `/var/doorman`, a fake page and changes to `tailscale serve`.

After every Chrome update, run the installer again: it copies Chrome again only if the version
changed. To undo everything: `sudo /bin/bash scripts/install-production.sh --uninstall` (this also
deletes the remembered passwords). `scripts/install-service-user.sh` is the base step the main
installer runs (`--dry-run` by default, `--apply`, `--no-load`, `--uninstall`); it can also be
used on its own.

## Configuration

Start from `config/doorman.production.example.json`; it won't start until the `<...>` placeholders
are replaced. `scripts/validate-config.js` validates a configuration without starting anything and
prints a summary.

| Key | Default | What it does |
|---|---|---|
| `dataDir` | `./data` (next to the config file) | Logs, temporary Chrome profiles, remembered passwords and the sites added from the phone |
| `agentTokenFile` | none | File with the agent token (or `DOORMAN_AGENT_TOKEN`; at least 32 characters) |
| `api.host` / `api.port` | `127.0.0.1` / `8711` | The agent's API. Loopback only |
| `approval.host` / `approval.port` | `127.0.0.1` / `8712` | The approval page. Loopback only |
| `approval.publicBaseUrl` | none | The https URL the phone uses (in production, the `tailscale serve` address). Requires `secureCookies: true` |
| `approval.allowedHosts` | `[]` | Extra `Host` values the approval page accepts, besides the public URL's |
| `approval.requireTailscaleLogin` | none | Only requests whose `Tailscale-User-Login` header equals this login are served |
| `approval.ttlSeconds` | `300` | Link lifetime (1 to 900). The agent can only shorten it (`ttl_seconds`) |
| `approval.otpTimeoutSeconds` | `180` | How long to wait for an SMS code |
| `approval.waitForStepSeconds` | `40` | Upper bound on how long the progress page holds a response while waiting for the next step |
| `approval.secureCookies` | `false` | `Secure` cookies; must be `true` with an https `publicBaseUrl` |
| `approval.preview` | `true` | Preview of the login page before approving |
| `target.cdpUrl` | none | The agent's Chrome DevTools endpoint, `http://127.0.0.1:<port>`; sessions are injected there |
| `target.denyPorts` | `[]` | Ports `cdpUrl` may never use |
| `browser.executablePath` | `/Applications/Google Chrome.app/...` | The doorman's Chrome (or `DOORMAN_CHROME`); in production, the root-owned copy |
| `browser.locale` | `en-US` | Language the doorman's Chrome presents to sites while it signs in (`navigator.language` and `Accept-Language`), as a language tag such as `en-US` or `es-CL`. Some sites change their login page, or its messages, by language |
| `browser.stepTimeoutSeconds` | `20` | Timeout for each step in the browser |
| `browser.outcomeTimeoutSeconds` | `60` | How long to wait for the sign-in's outcome (10 to 180) |
| `browser.keepProfileForInspection` | `false` | Development only: copies the temporary profile to `dataDir/inspection` |
| `checks.screenshotOcr` | `required` | `required`, `best-effort` or `off` |
| `limits.maxActiveRequests` | `3` | Concurrent requests (one per site at a time) |
| `ui.locale` | `en` | Language of the doorman's pages: `en` or `es` |
| `agent.name` | `the agent` (`el agente` with `es`) | How the agent is named on the page ("Assistant wants to sign in to…"). 1 to 40 letters, digits, spaces or `. _ ' -` |
| `remember.enabled` | `false` | Offers "Remember on this Mac" |
| `remember.maxAutoPerDay` | `10` | Automatic sign-ins per site in 24 hours (1 to 50) |
| `remember.deviceDays` | `180` | Lifetime in days of the history cookie on the phone (1 to 400) |
| `newSites.enabled` | `false` | Lets the agent propose sites that aren't in the configuration; the owner approves each one from the phone (see [New sites](#new-sites)) |
| `newSites.maxPerDay` | `5` | New-site requests in 24 hours (1 to 20) |

A site is registered in `sites[]` (a proposed new site uses the same keys):

| Key | What it does |
|---|---|
| `id`, `name` | The id the agent uses (lowercase letters, digits and hyphens) and the name shown to the owner |
| `origin` | Exact https origin (`scheme://host[:port]`, no path). http is accepted only for test sites on loopback |
| `allowedOrigins` | Other origins the sign-in may use (for example an identity provider) |
| `loginPath`, `landingPath` | The login page, and the page the agent opens after the hand-over |
| `selectors` | `username`, `password`, `submit`, `success`, `error` and, if there is an SMS step, `otp` and `otpSubmit` |
| `sessionCookies` | Explicit list of session cookies to hand over: `"name"` for the site's host, or `{"origin", "name"}` for an allowed origin |
| `sessionLocalStorage` | `{"keys": [...]}` (and optionally `origin`: the site's or one of `allowedOrigins`): localStorage keys to hand over instead of, or besides, cookies. When the keys appear, that also counts as "signed in", so `selectors.success` becomes optional |
| `successPath` | A path only reachable with a session (never `/`, and not containing the login page); reaching it also counts as "signed in" |
| `usernameKind` | `text` (default), `rut`, `email` or `number`: how the username is asked for, validated and typed |
| `rutFormat` | With `rut`: `dots` (default, `12.345.678-5`), `hyphen` (`12345678-5`) or `plain` (`123456785`) |
| `inputMode` | `fill` (default) or `type`, which types key by key so the site's input mask runs |
| `allowUsernameInPage` | `true` if the site shows the username after signing in (otherwise that blocks the hand-over) |
| `remember` | `false` opts the site out of "Remember on this Mac" |
| `actions` | Declarative plan-B actions: a path and the selectors to read (`{"path", "extract": {"field": "selector"}}`). Never arbitrary JavaScript |

**Public port.** Use a port that is free in `tailscale serve` and outside the ones that allow Funnel
in the tailnet (443, 8443 and 10000), so it can't be opened to the internet by mistake.

**Page language (`ui.locale`).** Everything the owner reads on the phone (approval, progress, SMS
code, result, expired or used links, history) comes from a text catalog, `src/i18n.js`, in two
languages: `en` (default) and `es`. The agent's name always comes from `agent.name`, and each
language inflects it its own way. To add a language, add another function to `src/i18n.js` with the
same keys (a test checks this) and its code to `LOCALES`. The agent API, the logs and the
command-line output don't change with the language. `browser.locale` is independent: it is the
language the sites see.

## Agent API

Loopback only, with `Authorization: Bearer <token>`. Requests with another `Host` get `421`.

| Method and path | Use |
|---|---|
| `GET /v1/health` | `{"ok": true}` |
| `GET /v1/sites` | Registered and learned sites (id, name, origin, actions, `remembered`, `learned`), `history_url` and `new_sites` (`{"enabled", "per_day", "left_today"}` or `{"enabled": false}`) |
| `POST /v1/login_request` `{"site": "…"}` | Asks for a sign-in. Optional: `"reason": "…"`, `"mode": "action", "action": "…"` (plan B) and `"ttl_seconds"` (only to shorten the link). With approval it answers `request_id`, `approval_url`, `expires_at` and `auto_skipped` (why it didn't sign in by itself, or `null`). With a remembered password it answers `auto: true` and no link: poll the status until the end. With `newSites.enabled`, `"new_site": {…}` (a site definition) instead of `site` proposes a site that isn't in the list: `new_site: true` and always a link |
| `GET /v1/requests/:id` | `pending → submitted → logging_in → [needs_otp] → checking → delivered \| completed \| blocked \| failed \| expired \| rejected \| cancelled`. When `delivered`: `delivered_cookies` (names only), `landing_url` and, if it was remembered, `result.remembered`; for a new site, `result.learned`. When `blocked`: where the leak was found, never the value. An automatic sign-in waiting for the code: `otp_url`. An automatic sign-in that failed: `error.fallback: "approval"` and, if the password was forgotten, `error.forgotten` |
| `POST /v1/requests/:id/cancel` | Cancels |
| `POST /v1/sites/:id/forget` | Forgets that site's remembered password: `{"site", "forgotten"}` |
| `POST /v1/sites/:id/forget_site` | Forgets a site added from the phone, and its remembered password: `{"site", "forgotten", "password_forgotten"}` |

Errors are JSON with a stable `error` code, for example `site_not_registered` (404), `bad_reason`
(400), `request_in_progress` (409, one active request per site) and `too_many_active_requests` (429).
New sites add `new_sites_disabled` (403), `bad_new_site` (400, with `detail`), `site_registered` and
`origin_registered` (409), `site_address_refused` (403, with `reason` and `host`),
`new_site_daily_limit` (429) and `too_many_learned_sites` (409).

### Agent client

`scripts/agent-client.js` reads the token from `~/.config/doorman/agent-token` (or
`DOORMAN_AGENT_TOKEN_FILE`) and calls the API at `DOORMAN_API` (default `http://127.0.0.1:8711`):

```bash
node scripts/agent-client.js sites
node scripts/agent-client.js request <site> [--action X] [--reason "why"]
node scripts/agent-client.js status <request_id>
node scripts/agent-client.js cancel <request_id>
node scripts/agent-client.js forget <site>
node scripts/agent-client.js propose <site.json|-> [--action X] [--reason "why"]   # newSites.enabled
node scripts/agent-client.js forget-site <site>
```

`request` prints the request. With an `approval_url`, the agent sends it to the owner. If the
doorman signs in by itself (`auto: true`), the client waits for the result (up to
`DOORMAN_WAIT_AUTO_MS`, 150 s by default): if the site asks for the code, it prints `otp_url` for
the owner; if the sign-in didn't end well, it asks again and prints the new request, with its link,
and what happened before in `fallback_from`. On stderr it reminds the agent to tell the owner about
every automatic sign-in.

`propose` reads a site definition from a file (or stdin with `-`) and sends it as `new_site`. The
answer is a request like any other, with `new_site: true` and the link for the owner.

## Files

| Path | What it is |
|---|---|
| `src/server.js` | Entry point: the agent API and the approval page (both on 127.0.0.1 only) |
| `src/api.js` | `login_request` (with approval or automatic, or a new site), status, cancel, sites, forget, forget_site |
| `src/approval.js` | Approval page: preview, credentials, "Remember", new sites, SMS code, reject, steps, screenshots and history |
| `src/i18n.js` | Text catalog for the pages: `en` (default) and `es`, chosen by `ui.locale` |
| `src/remember.js` | Remembered logins: encrypted vault, daily cap, history and what to do when each sign-in ends |
| `src/newsites.js` | New sites: the proposal's checks, public-address guard and browser pinning, the learned list, cap and history |
| `src/rut.js` | RUT: normalizes, verifies the check digit and formats it with dots, with a hyphen or plain |
| `src/fields.js` | Username kinds (`text`, `rut`, `email`, `number`): form field, validation, what is typed into the site and the read-back |
| `src/login.js` | Headless sign-in, preview, leak check, hand-over and plan B |
| `src/leakscan.js` | Leak detector (encoded variants and decoded views, files, OCR) |
| `src/cdp.js` | Minimal CDP client to inject cookies (`Storage.setCookies`) and localStorage keys |
| `src/log.js` | JSON logger with secret suppression |
| `src/config.js` | Configuration validation and site registry |
| `tools/ocr-vision.swift` | Local OCR with Vision: PNG on stdin, text on stdout, nothing on disk |
| `fake-site/server.js` | "Fake Bank": username + password + optional SMS, an HttpOnly cookie, leaking variants and a look-alike site |
| `test/` | Tests (`node --test`) with canary credentials |
| `scripts/install-production.sh` | One-step production install (sudo): requirements, install, Chrome test as a service, load, `tailscale serve` and summary. `--check` (no sudo) and `--uninstall` |
| `scripts/install-service-user.sh` | Base install: the `_doorman` user, root-owned code and runtime, data, token and LaunchDaemon |
| `scripts/test-chrome-service.js` | Quick check of headless Chrome + screenshot + OCR in the service's context |
| `scripts/io.github.crisandrews.doorman.plist` | LaunchDaemon template |
| `scripts/validate-config.js` | Validates a configuration without starting anything |
| `scripts/build-ocr.js` | Builds `build/ocr-vision` |
| `scripts/agent-client.js` | Client for the agent |
| `config/doorman.production.example.json` | Example configuration |
| `docs/new-sites.md` | New sites approved from the phone: flow, guards, API and an example definition |

## Limitations

- **No real isolation in development.** The doorman, the agent and the tests run as the same macOS
  user. The separation only exists with `_doorman`.
- **Memory.** JavaScript strings can't be wiped: the password stays in the doorman's memory until
  the garbage collector frees it. A memory dump would contain it.
- **Remembered passwords.** Root or the service account can decrypt them (the key is on the same
  disk, not in the keychain or a secure enclave). An automatic sign-in doesn't go through the phone:
  a compromised agent could use up the day's automatic sign-ins (it already sees the sessions) and
  not report them. The daily cap and the doorman's history, which the agent can't erase, limit this.
- **Preview.** For every request, the doorman opens the registered site's login page before the
  owner approves (typing nothing, with the same network filter). An agent can trigger those visits,
  one active request per site at a time.
- **Detector.** It finds the exact password and its known encodings: raw, URL, HTML, JSON, base64,
  hex, UTF-16LE, Latin-1 and RUT formats. It does not detect partial passwords, hashes, encryption,
  compression (gzip/brotli/snappy) or a site's own obfuscation. The OCR needs at least 8
  alphanumeric characters and has to read each alphanumeric run **completely**: a single misread
  character defeats it. In one of seven runs of the suite this happened with the random canary, and
  the positive control and the `canvas` leak test failed. A password made of common words can cause
  a false positive; that blocks the hand-over, it never lets anything through.
- **SMS code.** It is only looked for in the doorman's logs and outputs: it has already been used,
  and six digits would cause false positives in the browser.
- **Visible username.** If the site shows the username (for example the RUT) after signing in, the
  hand-over is blocked unless the site sets `allowUsernameInPage: true`.
- **Sessions that can't be handed over.** Sessions in `sessionStorage`, sessions bound to an IP
  address or a device fingerprint, and partitioned cookies (CHIPS). For those, use plan B. Seen in
  practice: a portal that keeps a JWT in `localStorage` and uses reCAPTCHA v3 (the doorman blocks
  Google's origins), and another that keeps its token in another origin's `sessionStorage`, asks for
  a 6-box code that submits itself and blocks headless Chrome.
- **The agent's user can control Tailscale** if it is an administrator: a compromised agent could
  point the doorman's URL to a fake page on the same host and port, and host-restricted autofill
  wouldn't stop that. Running the agent as a non-admin macOS user, or the doorman on another machine,
  helps.
- **Local port.** While the doorman is down, another local process could take its port on
  127.0.0.1. `tailscale serve` accepts `unix:/path.sock`; a socket inside `/var/doorman` would
  prevent this.
- **The doorman's Chrome doesn't update itself.** Run the installer again after each Chrome update.
- **Network filter.** Playwright doesn't intercept the hops of a redirect: a redirect chain from the
  allowed origin is not blocked (the destination receives that GET, with nothing typed). The doorman
  checks the final origin before typing, and the registered site's server always receives the
  password (it is the legitimate destination). New and learned sites close this gap: their browser
  can't resolve any host outside the approved ones.
- **New sites.** The owner is the last check on a new site's address: look-alike domains move from
  "a link that pretends to be the doorman" to "a site the agent proposes". The page shows the exact
  address in ASCII, every other address and an explicit confirmation. The password manager doesn't
  help here: on the approval page it matches the doorman's address, which is the same for every
  site. The address check is a point in time: the pin uses the address checked when the browser
  starts.
- **Simple flows.** Fixed selectors, and the login form in the main page (not in a cross-origin
  iframe). No captchas: if the site shows one, the sign-in fails; the doorman doesn't solve it and
  doesn't hide that it is an automated browser. Sites can detect headless Chrome.
- **After the hand-over,** the agent controls the session until it expires. For sensitive accounts,
  prefer plan B.
- **The link goes through the agent.** A compromised agent could use it up (denial of service) or
  send a fake link. Autofill restricted to the exact host, the page showing the site, the address
  and the preview, and Tailscale mitigate this. The `Tailscale-User-Login` header can be forged by
  a local process, because the backend is on loopback.
- **In-memory state.** A restart cancels pending requests (it fails safe). Remembered passwords are
  kept.
- **Not tested:** the real headers `tailscale serve` adds for requests from the phone, the password
  manager's host-restricted autofill on a URL with a port, the phone's SMS code autofill, and
  automatic sign-ins and previews against a real site.

## Risks found while building (fixed)

1. With a persistent profile, Chrome saved the typed username in `Default/Sessions/Session_*` and
   `Tabs_*`, its tab-restore state. The doorman's own file scan caught it. Fixed with an
   off-the-record context.
2. `DEBUG=pw:*` makes Playwright print the typed password. Fixed by clearing those variables at
   startup; a test runs with `DEBUG=pw:*` set.
3. Browsers normalize: a URL carries `'` as `%27`, `outerHTML` doesn't escape quotes and
   `innerText` skips hidden elements. The first version of the detector missed those leaks, and the
   positive controls exposed it. Fixed by decoding the scanned text and adding `textContent`.
4. If opening the link consumed it, a chat app's link preview would burn it. That's why the first
   valid submission consumes it, not opening it.
5. When injecting over CDP with only a `url`, Chrome stored the cookie with `sourcePort` 80 even
   though the site was on another port. If Chrome ever enforces port-bound cookies, those wouldn't
   work. As a precaution the doorman sends `sourcePort` and `sourceScheme` explicitly.

## License

[MIT](LICENSE)
