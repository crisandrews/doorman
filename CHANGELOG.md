# Changelog

All notable changes to Doorman are documented here. Doorman follows [Semantic Versioning](https://semver.org/), and [RELEASING.md](RELEASING.md) explains how a version goes out.

## [Unreleased]

Planned as 0.1.0, the first public release. As [RELEASING.md](RELEASING.md) requires, it is tagged after 48 hours on a real install.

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
