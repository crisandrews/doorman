# Changelog

All notable changes to Doorman are documented here. Doorman follows [Semantic Versioning](https://semver.org/), and [RELEASING.md](RELEASING.md) explains how a version goes out.

## [Unreleased]

### Added

- New sites approved from the phone (`newSites.enabled`, off by default): the agent proposes a site definition that isn't in the configuration, the approval page shows it as a new site with its exact address (ASCII and how an IDN reads), every other address and the preview, and the owner confirms it explicitly. If the sign-in ends well, the site is saved in Doorman's data directory and later requests use its id. Adding a site no longer needs a configuration change or `sudo`. See [docs/new-sites.md](docs/new-sites.md).
- Guards for new and learned sites: https on the default port with a public DNS name, no IP literals, local or special-use names or Doorman's own host, every host resolving only to public addresses (checked at request time, before the browser starts and before typing), and the browser pinned to those addresses so redirects to other hosts reach nothing. Plain CSS selectors only, at most 8 other origins, a daily cap on proposals and a history of who proposed what.
- `POST /v1/sites/:id/forget_site`, "Forget site" on the history page, and `propose` and `forget-site` in the agent client.
- `GET /v1/sites` reports `learned` per site and `new_sites` (enabled, per day, left today).

### Changed

- The agent API accepts request bodies up to 16 KB (it was 2 KB), to fit a site definition.

## [0.1.0] — 2026-12-20

### Why this release matters

An agent that needs a signed-in website usually ends up holding the password: pasted into the chat, read from a vault it can open, or typed by a script it controls. Doorman keeps the password out of the agent's reach. The owner approves each sign-in on their phone, Doorman signs in with its own browser and checks that the password didn't leak, and the agent gets only the session.

### Added

- Owner-approved sign-ins: the agent asks for a registered site, the owner approves it on their phone with their password manager, and Doorman signs in with its own headless Chrome.
- One-time codes (SMS) entered by the owner on the approval page.
- Leak checks before any handover: page, storage, cookies, screenshot OCR, exfiltration attempts and Doorman's own logs.
- Session handover to the agent's Chrome over CDP, limited to the registered session cookies, or a registered action that returns only its result.
- Optional "Remember on this Mac": encrypted remembered logins with a daily cap and a history only the owner can open.
- RUT usernames (Chilean ID) with or without dots and hyphen, with the check digit validated before the link is used.
- English and Spanish approval pages and a configurable browser locale.
- Production install as a hidden macOS service user with root-owned code and runtime, published only on the tailnet.
