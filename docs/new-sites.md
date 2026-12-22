# New sites, approved from the phone

By default the doorman signs in only to the sites in its configuration, and adding one means editing
`/opt/doorman/config.json` and running the installer again with `sudo`. With `newSites.enabled`, the
agent can also **propose** a site that isn't in the list. The owner sees it on the approval page as a
new site, with its exact address, and confirms it explicitly. If that sign-in ends well, the doorman
adds the site to its own list, in its data directory, and later requests use its id like any other.

It is off by default. Everything a registered site gets still applies: typing only into the exact
origin, the network filter limited to the approved origins, the read-back, SMS codes, the leak checks
and the hand-over of only the listed cookies. A new site gets the extra guards below.

## Turning it on

```json
"newSites": { "enabled": true, "maxPerDay": 5 }
```

| Key | Default | What it does |
|---|---|---|
| `newSites.enabled` | `false` | Lets the agent propose sites that aren't in the configuration |
| `newSites.maxPerDay` | `5` | New-site requests in 24 hours (1 to 20). Past it: `429 new_site_daily_limit` |

`scripts/validate-config.js` shows whether it is on. Changing it is a configuration change, so it
needs the installer once; after that, adding a site doesn't.

## The flow

1. The agent sends `POST /v1/login_request` with `new_site`: a site definition with the same keys as
   an entry of `sites[]` in the configuration (see [the README](../README.md#configuration)).
2. The doorman validates it with the configuration's own validator plus the checks below, resolves
   every host it names and, if everything is public, creates a single-use link like any other
   request. It opens the login page for the preview, pinned to the addresses it checked.
3. The approval page says **New site** and shows:
   - the exact address (origin) as the title, in ASCII. If it has international characters
     (punycode, `xn--`), how it reads too, with a warning about look-alike addresses;
   - the name the agent gave it, labelled as such;
   - every other address the sign-in will contact (`allowedOrigins`), or "No other address";
   - the reason, if the agent sent one, and the preview of the login page (always, even with
     `approval.preview: false`);
   - a required box: "I checked it: `<host>` is the right site". The doorman checks it too: without
     it the form comes back (422) and the link is not used up.
   There is no "Remember on this Mac" yet: that is offered from the next sign-in on.
4. If the sign-in ends well and the session is handed over, the doorman saves the definition in
   `dataDir/sites/learned.json` (directory 700, file 600, owned by the service user, written
   atomically). The result carries `result.learned: true`, and the final page says the site was
   added. From then on the agent asks for it by id, with an ordinary approval page.
5. If it doesn't end well (rejected, failed, expired, blocked, cancelled), nothing is added. The
   history records how it ended.

## Guards

- **Opt-in.** Off by default in the code, the example configuration and this README. While it is
  off, `new_site` gets `403 new_sites_disabled` and learned sites are neither loaded nor used.
- **Registered sites keep priority.** A proposal can't use the id (`409 site_registered`) or the
  origin (`409 origin_registered`) of a site in the configuration. If one is added to the
  configuration later with the same id or origin as a learned site, the learned one is ignored.
- **Addresses.** Every origin (the site's and each of `allowedOrigins`) must be https on the default
  port with a DNS name. Refused, with `403 site_address_refused` and a `reason`:
  - `not_https`, `not_default_port`;
  - `ip_address`: IP literals in any notation (`10.0.0.1`, `[::1]`, `2130706433`, `0x7f.1`);
  - `local_name`: `localhost` and special-use or private names: `.local`, `.localdomain`,
    `.internal`, `.intranet`, `.lan`, `.home`, `.corp`, `.private`, `.arpa`, `.test`, `.example`,
    `.invalid`, `.onion`, `.alt`, `.ts.net` and `.tailscale.net`;
  - `single_label` (a name without a dot), `trailing_dot`;
  - `own_host`: the doorman's own approval address (`publicBaseUrl` and `allowedHosts`), and its
    API, approval page and the agent's Chrome on loopback;
  - `private_address` (with `address_kind`): a name that resolves, even partly, to a loopback,
    private, shared (100.64.0.0/10, Tailscale), link-local, multicast, reserved or documentation
    address. IPv4 inside IPv6 (mapped, NAT64, 6to4) is judged as IPv4, and only global unicast IPv6
    counts as public;
  - `unresolvable`: a name that doesn't resolve within 5 seconds.
- **Checked three times and pinned.** The addresses are checked when the request arrives, before
  the doorman's Chrome starts (preview and sign-in) and right before typing. That Chrome starts with
  `--host-resolver-rules` mapping each host to the address just checked and `MAP * ~NOTFOUND`: it
  can't resolve any other name. This also stops the redirect hops that the network filter can't
  intercept (see Limitations in the README): a learned site that redirects to another host gets an
  error, and that host receives nothing. TLS still checks the certificate for the real host name.
- **The definition.**
  - Only the keys of a configuration site; an unknown key is refused (`400 bad_new_site` with a
    `detail`). Keys that start with `_` are comments and are dropped.
  - Selectors are plain CSS: no Playwright engines (`xpath=`, `text=`, `internal:`), no `>>` chains
    and no control characters.
  - `name`: one line, up to 60 characters, no control or formatting characters. The page uses the
    address as the title anyway.
  - At most 8 other origins.
  - Field selectors that are left out default to the standard attributes the password manager also
    relies on: `input[autocomplete~="username"]`, `input[autocomplete~="current-password"]` and,
    only when there is an `otpSubmit`, `input[autocomplete~="one-time-code"]`. Explicit selectors
    come first.
- **Changes need approval again.** The doorman keeps a hash of each learned definition. Proposing
  the same definition again is an ordinary request. A different one (another selector, path, cookie
  or origin) is a new-site request again: the page says the site was already added but its
  definition changed, and shows the previous address. If the owner doesn't approve it, the saved
  one stays.
- **Remembered logins only after it is learned.** A proposal never signs in by itself and never
  offers "Remember". Learning a site forgets any password remembered under its id.
- **Cap and history.** `newSites.maxPerDay` new-site requests per 24 hours (refused proposals don't
  count). `learned.json` keeps a history, and the log records `new_site_proposed` (with the origins),
  `new_site_learned`, `new_site_not_learned`, `learned_site_forgotten` and `login_request_rejected`
  (with the reason). No credentials, only ids, addresses, states and codes.
- **At most 50 learned sites** (`409 too_many_learned_sites`).

## Forgetting a site

- From the phone: `/history`, section "Sites you added", "Forget site" (with CSRF and the phone's
  cookie). The history page exists when `remember.enabled` is on; the phone that approved a new site
  gets its cookie when that sign-in ends well. The history also lists who proposed what and how each
  proposal ended.
- From the agent: `POST /v1/sites/<id>/forget_site` → `{"site", "forgotten": true,
  "password_forgotten"}`. A configuration site → `409 site_registered`. One with an active request →
  `409 request_in_progress`.

Forgetting a site also forgets its remembered password.

## Agent API

| Call | Answer |
|---|---|
| `POST /v1/login_request` `{"new_site": {…}, "reason": "…"}` | As with `site`, plus `new_site: true`. `site` is optional; if sent, it must equal the definition's `id`. A known learned definition answers `new_site: false` |
| `GET /v1/requests/:id` | `new_site: true` for a proposal; when it ends well, `result.learned: true` |
| `GET /v1/sites` | Each site has `learned: true \| false`; `new_sites`: `{"enabled", "per_day", "left_today"}` or `{"enabled": false}` |
| `POST /v1/sites/:id/forget_site` | Forgets a learned site |

Errors: `new_sites_disabled` (403), `bad_new_site` (400, with `detail`), `site_registered` and
`origin_registered` (409, with `site`), `site_address_refused` (403, with `reason`, `host` and, for
`private_address`, `address_kind`), `new_site_daily_limit` (429, with `per_day`) and
`too_many_learned_sites` (409).

With the client:

```bash
node scripts/agent-client.js propose site.json --reason "Check the order"
node scripts/agent-client.js forget-site <site>
```

## An example definition

```json
{
  "_comment": "Proposed by the agent; checked against the real login page",
  "id": "example-shop",
  "name": "Example Shop",
  "origin": "https://www.example-shop.com",
  "allowedOrigins": ["https://static.example-shop.com"],
  "loginPath": "/account/login",
  "landingPath": "/account",
  "usernameKind": "email",
  "selectors": {
    "username": "input[name=\"email\"]",
    "password": "input[name=\"password\"]",
    "submit": "button[type=\"submit\"]",
    "success": "nav [data-test=\"account-menu\"]",
    "error": "[role=\"alert\"]"
  },
  "sessionCookies": ["session_id"],
  "successPath": "/account"
}
```

Before proposing a site, the agent should look at its real login page (its own browser, with nothing
typed) to pick the selectors, the session cookies and the other origins the sign-in needs. A wrong
selector makes the sign-in fail; it never sends anything elsewhere.

## Limitations

- **The owner is the last check on the address.** A registered site was checked by hand before it
  went into the configuration; a new site is checked by the owner on the phone. The page puts the
  exact address first, shows punycode in ASCII, lists every other address and asks for an explicit
  confirmation. The password manager is no check here: on the approval page it matches the
  doorman's own address, the same for every site, so it offers the same items for a look-alike.
- **One address per host, at a point in time.** The pin uses the address checked when the browser
  starts (IPv4 first). A site whose address changes in the middle of a sign-in fails; the next
  request resolves again.
- **The agent writes the definition.** It decides the selectors and which cookies are handed over,
  always within the approved origins. A careless definition fails or hands over less, never more
  than those origins' listed cookies.
- **Testing.** The test suite runs the fake site on loopback. Only for that, the variable
  `DOORMAN_TEST_ALLOW_LOOPBACK_SITES=1` lets new sites use `127.0.0.1` and `localhost` (http, any
  port, never the doorman's own ports). The doorman reads it once at startup, removes it from its
  environment and logs a warning (`new_sites_test_loopback`). The production LaunchDaemon never sets
  it.
