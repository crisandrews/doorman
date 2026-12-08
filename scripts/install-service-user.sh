#!/bin/bash
# =====================================================================================
#  Doorman — install as a hidden macOS service
#  Usually run by scripts/install-production.sh. It can also be used on its own.
#  Compatible with /bin/bash 3.2 (the one macOS ships).
#
#  What it does (only with --apply and as root):
#    1. Creates the hidden group and user _doorman (UID 400–499, no shell, no password, hidden).
#    2. Installs the code in /opt/doorman/app (owned by root: the service CANNOT modify it).
#    3. Installs its own runtime, owned by root, so the agent's user account cannot alter what
#       _doorman runs (Homebrew's node and /Applications belong to that user):
#         - the official node from nodejs.org (pinned version and SHA-256, signature verified) in
#           /opt/doorman/runtime/node;
#         - a copy of Google Chrome (current version only, Google's signature verified) in
#           /opt/doorman/runtime. After Chrome updates, run this again to refresh it.
#    4. Creates /var/doorman (the service's home and data, 700) and /Library/Logs/Doorman (700),
#       both owned by _doorman.
#    5. Generates the agent token: /opt/doorman/agent-token (root:_doorman 640) and a copy for the
#       agent in ~<user>/.config/doorman/agent-token (600), written AS that user (root never
#       writes inside their home). It is never printed.
#    6. Copies the example configuration to /opt/doorman/config.json (if it doesn't exist).
#    7. Installs /Library/LaunchDaemons/io.github.crisandrews.doorman.plist. If the configuration is already the
#       real one, validates it as _doorman and (re)loads the service. With --no-load it doesn't
#       load it: install-production.sh does that after testing Chrome in the service's context.
#  What it does NOT do: touch Tailscale, your password manager, or the agent's Chrome or profile.
#
#  The account that runs sudo is the agent's user: it gets the copy of the agent token.
#
#  Usage:
#    bash scripts/install-service-user.sh                     # dry run: prints the commands
#    sudo /bin/bash scripts/install-service-user.sh --apply [--no-load]
#    sudo /bin/bash scripts/install-service-user.sh --uninstall
# =====================================================================================
set -euo pipefail
# Fixed PATH: as root, nothing runs from directories the agent's user can write
# (/opt/homebrew/bin, ~/bin, ~/.local/bin…).
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"

SVC_USER="_doorman"
SVC_GROUP="_doorman"
SVC_NAME="Doorman"
OPT_DIR="/opt/doorman"
APP_DIR="${OPT_DIR}/app"
RUNTIME_DIR="${OPT_DIR}/runtime"
HOME_DIR="/var/doorman"
DATA_DIR="${HOME_DIR}/data"
LOGS_DIR="/Library/Logs/Doorman"
PLIST="/Library/LaunchDaemons/io.github.crisandrews.doorman.plist"
LABEL="io.github.crisandrews.doorman"
TEST_LABEL="io.github.crisandrews.doorman.chrome-test"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Official node from nodejs.org (self-contained: it only links system libraries).
NODE_VERSION="v26.13.1"
NODE_TARBALL="node-${NODE_VERSION}-darwin-arm64.tar.gz"
NODE_SHA256="aec2514ea1ceb2ba52455e9ec65986f6749a06dd759e5db2a72e6889668c9735"
NODE_URL="https://nodejs.org/dist/${NODE_VERSION}/${NODE_TARBALL}"
NODE_RT="${RUNTIME_DIR}/node/bin/node"

CHROME_SRC="/Applications/Google Chrome.app"
CHROME_RT="${RUNTIME_DIR}/Google Chrome.app"
CHROME_FW="Contents/Frameworks/Google Chrome Framework.framework/Versions"
# Required signatures (Developer ID): if someone replaced /Applications/Google Chrome.app or the node
# download with something else, the installation stops.
GOOGLE_REQ='anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV"'
NODEJS_REQ='anchor apple generic and certificate leaf[subject.OU] = "HX7739G8FX"'

MODE="dry-run"
LOAD=1
for arg in "$@"; do
  case "$arg" in
    --apply) MODE="apply" ;;
    --uninstall) MODE="uninstall" ;;
    --dry-run) MODE="dry-run" ;;
    --no-load) LOAD=0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

run() {
  if [[ "$MODE" == "dry-run" ]]; then
    printf '  [dry run] %q' "$1"; shift; printf ' %q' "$@"; printf '\n'
  else
    "$@"
  fi
}

need_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "This mode needs sudo (the admin account's password)." >&2
    exit 1
  fi
}

TARGET_USER="${SUDO_USER:-$(id -un)}"
TARGET_HOME="$(dscl . -read "/Users/${TARGET_USER}" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
cd /   # sudo -u _doorman cannot enter the repo directory

# ---- Uninstall ---------------------------------------------------------------------------
if [[ "$MODE" == "uninstall" ]]; then
  need_root
  launchctl bootout "system/${TEST_LABEL}" 2>/dev/null || true
  launchctl bootout "system/${LABEL}" 2>/dev/null || true
  rm -f "$PLIST"
  # macOS (App Management) won't let anything delete files inside an .app that has run; renaming it works.
  if [[ -d "$CHROME_RT" ]]; then mv "$CHROME_RT" "${RUNTIME_DIR}/.delete-chrome-$$"; fi
  rm -rf "$OPT_DIR" "$HOME_DIR" "$LOGS_DIR"
  dscl . -delete "/Users/${SVC_USER}" 2>/dev/null || true
  dscl . -delete "/Groups/${SVC_GROUP}" 2>/dev/null || true
  if [[ -n "$TARGET_HOME" && "$TARGET_USER" != "root" ]]; then
    sudo -u "$TARGET_USER" /bin/rm -f "${TARGET_HOME}/.config/doorman/agent-token" || true
    sudo -u "$TARGET_USER" /bin/rmdir "${TARGET_HOME}/.config/doorman" 2>/dev/null || true
  fi
  echo "Doorman uninstalled (user, service, /opt/doorman, /var/doorman, logs and the agent's token copy)."
  exit 0
fi

# ---- Preflight checks --------------------------------------------------------------------
[[ "$(uname -m)" == "arm64" ]] || { echo "This installer pins node for Apple Silicon (arm64)." >&2; exit 1; }
[[ -x "${CHROME_SRC}/Contents/MacOS/Google Chrome" ]] || { echo "Google Chrome is missing from /Applications." >&2; exit 1; }
[[ -x "${REPO_DIR}/build/ocr-vision" ]] || { echo "build/ocr-vision is missing: run 'npm run build' as your user." >&2; exit 1; }
if [[ -d "${REPO_DIR}/node_modules/playwright-core" ]]; then
  PW_SRC="${REPO_DIR}/node_modules/playwright-core"
else
  echo "playwright-core is missing: run 'npm install' in ${REPO_DIR} as your user (never as root)." >&2
  exit 1
fi
if [[ -z "$TARGET_HOME" || "$TARGET_USER" == "root" ]]; then
  echo "Run this with sudo from the agent's user account (not as root directly): it needs to know who gets the token copy." >&2
  exit 1
fi

pick_free_id() {
  # first free ID between 400 and 499 (the range for service accounts, hidden from the login window)
  local used
  used="$( (dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID) | awk '{print $2}' | sort -n | uniq)"
  for id in $(seq 400 499); do
    if ! grep -qx "$id" <<<"$used"; then echo "$id"; return 0; fi
  done
  return 1
}

[[ "$MODE" == "apply" ]] && need_root
echo "Mode: ${MODE}. Service user: ${SVC_USER}. Service node: ${NODE_RT} (${NODE_VERSION}). Agent's user: ${TARGET_USER}."

# ---- 1. Hidden user and group --------------------------------------------------------------
if dscl . -read "/Users/${SVC_USER}" >/dev/null 2>&1; then
  echo "User ${SVC_USER} already exists: not recreated."
else
  SVC_ID="$(pick_free_id)" || { echo "No free IDs between 400 and 499." >&2; exit 1; }
  echo "Creating ${SVC_USER} with UID/GID ${SVC_ID}"
  run dscl . -create "/Groups/${SVC_GROUP}"
  run dscl . -create "/Groups/${SVC_GROUP}" PrimaryGroupID "$SVC_ID"
  run dscl . -create "/Groups/${SVC_GROUP}" RealName "$SVC_NAME"
  run dscl . -create "/Groups/${SVC_GROUP}" Password '*'
  run dscl . -create "/Users/${SVC_USER}"
  run dscl . -create "/Users/${SVC_USER}" UniqueID "$SVC_ID"
  run dscl . -create "/Users/${SVC_USER}" PrimaryGroupID "$SVC_ID"
  run dscl . -create "/Users/${SVC_USER}" UserShell /usr/bin/false
  run dscl . -create "/Users/${SVC_USER}" NFSHomeDirectory "$HOME_DIR"
  run dscl . -create "/Users/${SVC_USER}" RealName "$SVC_NAME"
  run dscl . -create "/Users/${SVC_USER}" Password '*'
  run dscl . -create "/Users/${SVC_USER}" IsHidden 1
  run dscl . -append "/Groups/${SVC_GROUP}" GroupMembership "$SVC_USER"
  run dscacheutil -flushcache
fi

# ---- 2. Code (owned by root, read-only for the service) --------------------------------------
# Local files (the real configuration, private notes, tokens) never go into the app directory.
run mkdir -p "$APP_DIR" "$RUNTIME_DIR"
run rsync -a --delete --exclude .git --exclude node_modules --exclude data --exclude tmp --exclude test \
  --exclude '*.local.json' --exclude '*.local.md' --exclude 'agent-token*' \
  "${REPO_DIR}/" "${APP_DIR}/"
run mkdir -p "${APP_DIR}/node_modules"
run rsync -a --delete "${PW_SRC}/" "${APP_DIR}/node_modules/playwright-core/"
# No recursive chown/chmod over all of /opt/doorman: the Chrome copy is handled separately (see 3).
run chown root:wheel "$OPT_DIR" "$RUNTIME_DIR"
run chmod 755 "$OPT_DIR" "$RUNTIME_DIR"
run chown -R -h root:wheel "$APP_DIR"
run chmod -R go-w "$APP_DIR"
run chmod 755 "$APP_DIR"

# ---- 3. Own runtime (owned by root) -----------------------------------------------------------
install_node_runtime() {
  local stamp="${RUNTIME_DIR}/node/.sha256"
  if [[ -x "$NODE_RT" && -f "$stamp" && "$(cat "$stamp")" == "$NODE_SHA256" ]]; then
    echo "node ${NODE_VERSION} is already in ${RUNTIME_DIR}/node."
    return 0
  fi
  if [[ "$MODE" == "dry-run" ]]; then
    echo "  [dry run] download ${NODE_URL}"
    echo "  [dry run] verify SHA-256 ${NODE_SHA256}; abort if it doesn't match"
    echo "  [dry run] install bin/node and LICENSE in ${RUNTIME_DIR}/node (root:wheel, 755)"
    return 0
  fi
  local tmp got src
  tmp="$(mktemp -d /private/var/tmp/doorman-node.XXXXXX)"
  echo "Downloading node ${NODE_VERSION} from nodejs.org…"
  if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 900 -o "${tmp}/${NODE_TARBALL}" "$NODE_URL"; then
    rm -rf "$tmp"; echo "Could not download ${NODE_URL} (no internet?)." >&2; return 1
  fi
  got="$(shasum -a 256 "${tmp}/${NODE_TARBALL}" | awk '{print $1}')"
  if [[ "$got" != "$NODE_SHA256" ]]; then
    rm -rf "$tmp"; echo "node's SHA-256 doesn't match the pinned one: not installing it." >&2; return 1
  fi
  tar -xzf "${tmp}/${NODE_TARBALL}" -C "$tmp"
  src="${tmp}/node-${NODE_VERSION}-darwin-arm64"
  rm -rf "${RUNTIME_DIR}/node.new"
  mkdir -p "${RUNTIME_DIR}/node.new/bin"
  install -o root -g wheel -m 755 "${src}/bin/node" "${RUNTIME_DIR}/node.new/bin/node"
  install -o root -g wheel -m 644 "${src}/LICENSE" "${RUNTIME_DIR}/node.new/LICENSE"
  printf '%s\n' "$NODE_SHA256" > "${RUNTIME_DIR}/node.new/.sha256"
  chown -R -h root:wheel "${RUNTIME_DIR}/node.new"
  chmod -R go-w "${RUNTIME_DIR}/node.new"
  codesign --verify --strict -R="$NODEJS_REQ" "${RUNTIME_DIR}/node.new/bin/node" || { rm -rf "$tmp"; echo "node doesn't carry the Node.js Foundation's signature." >&2; return 1; }
  [[ "$("${RUNTIME_DIR}/node.new/bin/node" --version)" == "$NODE_VERSION" ]] || { rm -rf "$tmp"; echo "The downloaded node doesn't respond." >&2; return 1; }
  rm -rf "${RUNTIME_DIR}/node"
  mv "${RUNTIME_DIR}/node.new" "${RUNTIME_DIR}/node"
  rm -rf "$tmp"
  echo "node ${NODE_VERSION} installed in ${RUNTIME_DIR}/node (SHA-256 verified)."
}

install_chrome_runtime() {
  local cur have="" excl=() d n stage
  cur="$(readlink "${CHROME_SRC}/${CHROME_FW}/Current" || true)"
  [[ -n "$cur" && -d "${CHROME_SRC}/${CHROME_FW}/${cur}" ]] || { echo "Could not read Chrome's current version in /Applications." >&2; return 1; }
  [[ -f "${RUNTIME_DIR}/chrome.version" ]] && have="$(cat "${RUNTIME_DIR}/chrome.version")"
  if [[ "$have" == "$cur" && -x "${CHROME_RT}/Contents/MacOS/Google Chrome" ]]; then
    echo "Chrome ${cur} is already copied to ${RUNTIME_DIR}."
    return 0
  fi
  for d in "${CHROME_SRC}/${CHROME_FW}"/*; do
    n="$(basename "$d")"
    [[ "$n" == "Current" || "$n" == "$cur" ]] && continue
    excl+=(--exclude "/${CHROME_FW}/${n}")
  done
  echo "Chrome ${cur}: own copy in ${CHROME_RT} (current version only, ~800 MB)."
  # Copied to a new directory and swapped in one step: macOS won't let anything modify files inside an .app
  # that has run (App Management), but it can be renamed and deleted once renamed.
  stage="${RUNTIME_DIR}/.new-chrome"
  run rm -rf "$stage"
  run mkdir -p "$stage"
  run rsync -a ${excl[@]+"${excl[@]}"} "${CHROME_SRC}/" "${stage}/Google Chrome.app/"
  # macOS rsync doesn't copy extended attributes; just in case, remove quarantine (fails if there is none).
  run xattr -dr com.apple.quarantine "${stage}/Google Chrome.app" 2>/dev/null || true
  run chown -R -h root:wheel "$stage"
  run chmod -R go-w "$stage"
  run codesign --verify --deep --strict -R="$GOOGLE_REQ" "${stage}/Google Chrome.app"
  if [[ "$MODE" == "dry-run" ]]; then
    echo "  [dry run] swap ${CHROME_RT} for the new (already verified) copy and delete the old one"
    return 0
  fi
  if [[ -d "$CHROME_RT" ]]; then mv "$CHROME_RT" "${RUNTIME_DIR}/.old-chrome-$$"; fi
  mv "${stage}/Google Chrome.app" "$CHROME_RT"
  rm -rf "$stage" "${RUNTIME_DIR}/.old-chrome-$$"
  printf '%s\n' "$cur" > "${RUNTIME_DIR}/chrome.version"
  chmod 644 "${RUNTIME_DIR}/chrome.version"
}

install_node_runtime
install_chrome_runtime

# ---- 4. The service's home, data and logs -------------------------------------------------
run mkdir -p "$DATA_DIR" "$LOGS_DIR"
run chown -R "${SVC_USER}:${SVC_GROUP}" "$HOME_DIR"
run chmod 700 "$HOME_DIR" "$DATA_DIR"
# launchd opens StandardOutPath/StandardErrorPath with the service's identity: the directory has to
# belong to _doorman. The logs carry no secrets (the logger suppresses them).
run chown "${SVC_USER}:${SVC_GROUP}" "$LOGS_DIR"
run chmod 700 "$LOGS_DIR"

# ---- 5. Agent token (never printed) ---------------------------------------------------------
if [[ "$MODE" == "apply" && ! -s "${OPT_DIR}/agent-token" ]]; then
  ( umask 077; openssl rand -base64 48 | tr -d '\n/+=' > "${OPT_DIR}/agent-token" )
fi
run chown "root:${SVC_GROUP}" "${OPT_DIR}/agent-token"
run chmod 640 "${OPT_DIR}/agent-token"
if [[ "$MODE" == "apply" ]]; then
  # The agent's copy is written as that user: a symlink planted in their home cannot make root
  # write anywhere else.
  sudo -u "$TARGET_USER" /bin/sh -c 'umask 077; d="$1/.config/doorman"; mkdir -p "$d" && chmod 700 "$d" && cat > "$d/agent-token.new" && mv -f "$d/agent-token.new" "$d/agent-token" && chmod 600 "$d/agent-token"' \
    sh "$TARGET_HOME" < "${OPT_DIR}/agent-token"
else
  echo "  [dry run] (as ${TARGET_USER}) copy the token to ${TARGET_HOME}/.config/doorman/agent-token (600)"
fi

# ---- 6. Configuration ------------------------------------------------------------------------
CONFIG_FRESH=0
if [[ ! -f "${OPT_DIR}/config.json" ]]; then
  CONFIG_FRESH=1
  run cp "${REPO_DIR}/config/doorman.production.example.json" "${OPT_DIR}/config.json"
fi
run chown "root:${SVC_GROUP}" "${OPT_DIR}/config.json"
run chmod 640 "${OPT_DIR}/config.json"

# ---- 7. LaunchDaemon -------------------------------------------------------------------------
TMP_PLIST="$(mktemp -t doorman-plist)"
sed -e "s#__NODE__#${NODE_RT}#g" -e "s#__APP__#${APP_DIR}#g" -e "s#__HOME__#${HOME_DIR}#g" -e "s#__LOGS__#${LOGS_DIR}#g" \
  "${REPO_DIR}/scripts/io.github.crisandrews.doorman.plist" > "$TMP_PLIST"
plutil -lint "$TMP_PLIST" >/dev/null
run install -o root -g wheel -m 644 "$TMP_PLIST" "$PLIST"
rm -f "$TMP_PLIST"

reload_daemon() {
  # Idempotent: if it was already loaded, it is unloaded (and waited for) before loading it again.
  run launchctl enable "system/${LABEL}"
  if launchctl print "system/${LABEL}" >/dev/null 2>&1; then
    run launchctl bootout "system/${LABEL}" || true
    if [[ "$MODE" == "apply" ]]; then
      for _ in $(seq 1 40); do launchctl print "system/${LABEL}" >/dev/null 2>&1 || break; sleep 0.5; done
    fi
  fi
  run launchctl bootstrap system "$PLIST"
}

if [[ "$LOAD" == "0" ]]; then
  echo "Service installed WITHOUT loading it (--no-load): install-production.sh loads it after testing Chrome."
elif [[ "$CONFIG_FRESH" == "1" ]]; then
  echo "Configuration just copied from the example: the service is NOT loaded yet."
  echo "Install the real configuration (or run scripts/install-production.sh) and then:"
  echo "  sudo -u ${SVC_USER} env DOORMAN_CONFIG=${OPT_DIR}/config.json ${NODE_RT} ${APP_DIR}/scripts/validate-config.js"
  echo "  sudo launchctl bootstrap system ${PLIST}"
else
  run sudo -u "$SVC_USER" env "DOORMAN_CONFIG=${OPT_DIR}/config.json" "$NODE_RT" "${APP_DIR}/scripts/validate-config.js"
  reload_daemon
fi

cat <<EOF

Next (scripts/install-production.sh does this; see the README, "Production install"):
  - Check the service:     sudo launchctl print system/${LABEL} | head -30
  - Expose it ONLY to the tailnet (never 'tailscale funnel'), on the publicBaseUrl port:
      tailscale serve --bg --https=<port> http://127.0.0.1:8712
  - Tailnet policy: that port on this Mac reachable only from the owner's phone.
  - Password manager (on the phone): the doorman's URL on each registered site's item, with
    autofill restricted to that exact host.
EOF
