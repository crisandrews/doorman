# Releasing Doorman

Doorman holds the keys to real accounts, so a version is released only after it has run on a real install.

1. Changes reach `main` through pull requests, and `npm test` passes on macOS before each merge.
2. Install the candidate on a real Mac (see [Upgrading an install](#upgrading-an-install)) and use it for at least 48 hours: approvals, one-time codes, remembered logins, the leak checks and the handover.
3. Pick the version with [Semantic Versioning](https://semver.org/) and set it with `npm version <major|minor|patch> --no-git-tag-version`. Before 1.0.0, a change that breaks the agent API, the configuration format or the install paths bumps the minor version.
4. In `CHANGELOG.md`, move the `[Unreleased]` notes under `## [X.Y.Z] — YYYY-MM-DD` and open them with a short "Why this release matters".
5. Commit as `Release vX.Y.Z`, tag that commit `vX.Y.Z` and push both.
6. Publish a GitHub release from the tag, with that changelog section as its notes, and mark it as the latest release.

## Upgrading an install

From the clone on the Mac that runs Doorman:

```bash
git pull
npm ci && npm run build
/bin/bash scripts/install-production.sh --check
sudo /bin/bash scripts/install-production.sh
```

Running the installer again replaces the code and the runtime under `/opt/doorman` and restarts the service. It keeps the data in `/var/doorman` (remembered logins included) and the agent token, and when the configuration changes it keeps the previous one with a `.previous` suffix.
