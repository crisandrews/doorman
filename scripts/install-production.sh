#!/bin/bash
# =====================================================================================
#  Doorman — production install on this Mac, in one step.
#
#    sudo /bin/bash scripts/install-production.sh               # apply
#    /bin/bash scripts/install-production.sh --check            # only show what it would do (no sudo)
#    sudo /bin/bash scripts/install-production.sh --uninstall   # remove everything, remembered passwords included
#
#  Run it from the admin account the agent runs under: that account gets the agent token.
#  It asks for the admin password once (sudo's). It stops at the first error and says how to
#  undo. It is safe to repeat: it refreshes the code, runtime and configuration and reloads the
#  service. With an explicit /bin/bash, sudo cannot pick up a bash from the user's PATH.
#
#  In order:
#    0. Checks the requirements without changing anything (files, configuration, Tailscale, ports, disk).
#    1. install-service-user.sh --apply --no-load: hidden user _doorman, code and own runtime
#       (node + Chrome) owned by root, data, logs, token and the LaunchDaemon, not loaded yet.
#    2. Installs config/doorman.production.local.json as /opt/doorman/config.json (root:_doorman 640).
#    3. Validates it as _doorman (the README's command) and checks owners and permissions.
#    4. Tests headless Chrome + screenshot + OCR as a temporary LaunchDaemon of _doorman, that is,
#       without a GUI session. It only goes on if that passes.
#    5. Loads the LaunchDaemon and checks it (launchctl print, ports, local responses).
#    6. tailscale serve --bg --https=<port> http://127.0.0.1:8712 (tailnet only; never funnel) and
#       tests the public URL from this Mac.
#    7. Summary.
# =====================================================================================
set -Eeuo pipefail
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"
umask 022

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SELF="${REPO_DIR}/scripts/install-production.sh"
INSTALL="${REPO_DIR}/scripts/install-service-user.sh"
CONFIG_SRC="${REPO_DIR}/config/doorman.production.local.json"
CONFIG_EXAMPLE="${REPO_DIR}/config/doorman.production.example.json"
OPT_DIR="/opt/doorman"
APP_DIR="${OPT_DIR}/app"
CONFIG_DST="${OPT_DIR}/config.json"
TOKEN="${OPT_DIR}/agent-token"
RUNTIME_DIR="${OPT_DIR}/runtime"
NODE_RT="${RUNTIME_DIR}/node/bin/node"
CHROME_RT_EXE="${RUNTIME_DIR}/Google Chrome.app/Contents/MacOS/Google Chrome"
SVC_USER="_doorman"
LABEL="io.github.crisandrews.doorman"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"
TEST_LABEL="io.github.crisandrews.doorman.chrome-test"
LOGS_DIR="/Library/Logs/Doorman"
TEST_LOG="${LOGS_DIR}/chrome-test.log"
JQ="/usr/bin/jq"
PLISTBUDDY="/usr/libexec/PlistBuddy"
TS_BIN="/Applications/Tailscale.app/Contents/MacOS/tailscale"
[[ -x "$TS_BIN" ]] || TS_BIN="/usr/local/bin/tailscale"

MODE="apply"
case "${1:-}" in
  "") MODE="apply" ;;
  --check) MODE="check" ;;
  --uninstall) MODE="uninstall" ;;
  -h|--help) sed -n '2,/^# =====/p' "$SELF"; exit 0 ;;
  *) echo "Unknown option: $1 (use --check, --uninstall or nothing)" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { echo "Too many arguments." >&2; exit 2; }

# ---- Output, errors and cleanup ----------------------------------------------------------
STEP="setup"
WARNINGS=()
TMPD=""
step() { STEP="$1"; printf '\n== %s ==\n' "$1"; }
ok() { printf '  ✓ %s\n' "$1"; }
info() { printf '    %s\n' "$1"; }
plan() { printf '  → %s\n' "$1"; }
warn() { printf '  ! %s\n' "$1"; WARNINGS+=("$1"); }

undo_hint() {
  if [[ "$MODE" == "apply" ]]; then
    printf '  Fix what is reported and run the same command again (it is safe to repeat).\n' >&2
    printf '  To undo whatever got installed:\n    sudo /bin/bash %s --uninstall\n' "$SELF" >&2
  fi
}
die() {
  trap - ERR
  printf '\n✗ Step "%s": %s\n' "$STEP" "$1" >&2
  undo_hint
  exit 1
}
on_err() {
  local rc=$? line=$1
  trap - ERR
  printf '\n✗ Step "%s" failed (line %s of install-production.sh, exit code %s). Stopped there.\n' "$STEP" "$line" "$rc" >&2
  undo_hint
  exit "$rc"
}
trap 'on_err $LINENO' ERR
cleanup() {
  if [[ $EUID -eq 0 ]]; then launchctl bootout "system/${TEST_LABEL}" >/dev/null 2>&1 || true; fi
  if [[ -n "$TMPD" ]]; then rm -rf "$TMPD"; fi
}
trap cleanup EXIT

# ---- Identities -------------------------------------------------------------------------------
if [[ "$MODE" == "check" ]]; then
  HUMAN="$(id -un)"
else
  [[ $EUID -eq 0 ]] || { echo "This mode needs sudo:  sudo /bin/bash ${SELF}${1:+ $1}" >&2; exit 1; }
  HUMAN="${SUDO_USER:-}"
  [[ -n "$HUMAN" && "$HUMAN" != "root" ]] || { echo "Run it with sudo from the admin account the agent runs under (not as root directly)." >&2; exit 1; }
fi
HUMAN_HOME="$(dscl . -read "/Users/${HUMAN}" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
cd /   # _doorman cannot enter the repo directory

# Runs as the admin account (anything that lives in its home or in /opt/homebrew never runs as root).
as_user() { if [[ $EUID -eq 0 ]]; then sudo -u "$HUMAN" -- "$@"; else "$@"; fi; }
ts() { as_user "$TS_BIN" "$@"; }
# Tailscale writes: as the admin account first (the usual owner of the other `serve` entries); as root if that fails.
ts_write() { as_user "$TS_BIN" "$@" || { [[ $EUID -eq 0 ]] && "$TS_BIN" "$@"; }; }

http_code() { curl -s -o /dev/null -w '%{http_code}' --max-time "${2:-5}" "${@:3}" "$1" || true; }

# uid of the processes listening on <port> on 127.0.0.1, ::1 or all interfaces (empty if none).
# What listens only on another IP doesn't count: with `tailscale serve --https=<port>`, tailscaled listens on that
# same number on the tailnet IPs, which doesn't clash with the doorman on 127.0.0.1 (it showed up when re-running).
listener_uids() {
  lsof -nP -iTCP:"$1" -sTCP:LISTEN -Fun 2>/dev/null | awk -v port="$1" '
    /^u/ { uid = substr($0, 2) }
    /^n/ { a = substr($0, 2)
           if (a == "127.0.0.1:" port || a == "[::1]:" port || a == "*:" port) seen[uid] = 1 }
    END { for (u in seen) print u }' | sort -u || true
}
listeners_desc() { # "command (pid, user, address)" for everything listening on <port>
  lsof -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $1" (pid "$2", "$3", "$9")"}' | sort -u | tr '\n' ' ' || true
}

# ---- Configuration values ---------------------------------------------------------------------
[[ -f "$CONFIG_SRC" ]] || die "${CONFIG_SRC} does not exist (start from ${CONFIG_EXAMPLE})"
[[ -x "$JQ" ]] || die "${JQ} is missing (it ships with macOS 15 or later)"
$JQ -e . "$CONFIG_SRC" >/dev/null 2>&1 || die "${CONFIG_SRC} is not valid JSON"
PUBLIC_URL="$($JQ -r '.approval.publicBaseUrl // ""' "$CONFIG_SRC")"
PUBLIC_HOSTPORT="${PUBLIC_URL#https://}"; PUBLIC_HOSTPORT="${PUBLIC_HOSTPORT%%/*}"
PUBLIC_HOST="${PUBLIC_HOSTPORT%%:*}"
PUBLIC_PORT="443"; [[ "$PUBLIC_HOSTPORT" == *:* ]] && PUBLIC_PORT="${PUBLIC_HOSTPORT##*:}"
BACKEND_PORT="$($JQ -r '.approval.port // 8712' "$CONFIG_SRC")"
API_PORT="$($JQ -r '.api.port // 8711' "$CONFIG_SRC")"
TS_LOGIN="$($JQ -r '.approval.requireTailscaleLogin // ""' "$CONFIG_SRC")"
CHROME_CFG="$($JQ -r '.browser.executablePath // ""' "$CONFIG_SRC")"
SITES="$($JQ -r '[.sites[]?.id] | if length == 0 then "(none)" else join(", ") end' "$CONFIG_SRC")"
BACKEND="http://127.0.0.1:${BACKEND_PORT}"

# ---- 0. Requirements (changes nothing) --------------------------------------------------------
check_requirements() {
  step "0. Requirements (no changes)"
  [[ "$(uname -m)" == "arm64" ]] || die "this installer is for Apple Silicon (arm64)"
  [[ -f "$INSTALL" ]] || die "${INSTALL} is missing"
  [[ -x "${REPO_DIR}/build/ocr-vision" ]] || die "build/ocr-vision is missing: run 'npm run build' in ${REPO_DIR} (as ${HUMAN})"
  [[ -d "${REPO_DIR}/node_modules/playwright-core" ]] || die "node_modules/playwright-core is missing: run 'npm install' in ${REPO_DIR} (as ${HUMAN})"
  [[ -x "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" ]] || die "Google Chrome is missing from /Applications"
  ok "repo ready: OCR helper built, playwright-core, Chrome in /Applications"

  local head dirty
  head="$(as_user /usr/bin/git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo '?')"
  dirty="$(as_user /usr/bin/git -C "$REPO_DIR" status --porcelain --untracked-files=no 2>/dev/null || true)"
  if [[ -n "$dirty" ]]; then
    warn "the repo has uncommitted changes (installing them anyway): $(printf '%s' "$dirty" | tr '\n' ' ')"
  else
    ok "repo without pending changes (commit ${head})"
  fi

  # Configuration: the basics with jq; the full validation runs as _doorman in step 3.
  [[ "$PUBLIC_URL" == https://* ]] || die "approval.publicBaseUrl must be https://…"
  $JQ -e --arg hp "$PUBLIC_HOSTPORT" 'any(.approval.allowedHosts[]?; . == $hp)' "$CONFIG_SRC" >/dev/null \
    || die "approval.allowedHosts must include ${PUBLIC_HOSTPORT}"
  $JQ -e '.approval.secureCookies == true' "$CONFIG_SRC" >/dev/null || die "approval.secureCookies must be true"
  [[ -n "$TS_LOGIN" ]] || die "approval.requireTailscaleLogin is missing"
  [[ "$CHROME_CFG" == "$CHROME_RT_EXE" ]] || die "browser.executablePath must be the root-owned copy: ${CHROME_RT_EXE}"
  [[ "$BACKEND_PORT" != "$API_PORT" ]] || die "api.port and approval.port cannot be the same"
  local node_dev=""
  for n in "$NODE_RT" /opt/homebrew/bin/node /usr/local/bin/node; do [[ -x "$n" ]] && { node_dev="$n"; break; }; done
  if [[ -n "$node_dev" ]]; then
    local out
    out="$(as_user env DOORMAN_CONFIG="$CONFIG_SRC" "$node_dev" "${REPO_DIR}/scripts/validate-config.js" 2>&1)" \
      || die "the configuration does not validate: ${out}"
    ok "valid configuration: ${out%%$'\n'*}"
    if [[ "$out" == *$'\n'Agent:* ]]; then ok "${out##*$'\n'}"; fi
  fi
  ok "public URL: ${PUBLIC_URL} → ${BACKEND} · required login: ${TS_LOGIN} · sites: ${SITES}"

  # Tailscale
  [[ -x "$TS_BIN" ]] || die "the Tailscale CLI was not found"
  local st self_dns certs state login srv handlers want funnel tcp fports
  st="$(ts status --json 2>/dev/null)" || die "Tailscale is not responding (is it open and connected?)"
  state="$($JQ -r '.BackendState' <<<"$st")"
  [[ "$state" == "Running" ]] || die "Tailscale is not connected (state: ${state})"
  self_dns="$($JQ -r '.Self.DNSName | rtrimstr(".")' <<<"$st")"
  [[ "$self_dns" == "$PUBLIC_HOST" ]] || die "the configuration is for ${PUBLIC_HOST}, but this Mac is ${self_dns}"
  certs="$($JQ -r --arg h "$PUBLIC_HOST" 'any((.CertDomains // [])[]; . == $h)' <<<"$st")"
  [[ "$certs" == "true" ]] || die "Tailscale HTTPS is not enabled for ${PUBLIC_HOST} (Tailscale admin console → DNS → HTTPS Certificates)"
  login="$($JQ -r '.User[(.Self.UserID|tostring)].LoginName // ""' <<<"$st")"
  [[ "$login" == "$TS_LOGIN" ]] || warn "this Mac's Tailscale login is ${login}; the page will require ${TS_LOGIN} (the phone's)"
  ok "Tailscale connected: ${self_dns}, HTTPS enabled, login ${login}"

  fports="$($JQ -r '[(.Self.CapMap // {}) | keys[] | select(startswith("https://tailscale.com/cap/funnel-ports?ports=")) | ltrimstr("https://tailscale.com/cap/funnel-ports?ports=")] | join(",")' <<<"$st")"
  if [[ ",${fports}," == *",${PUBLIC_PORT},"* ]]; then
    warn "port ${PUBLIC_PORT} allows Funnel in this tailnet (${fports}); better use one outside that list"
  else
    ok "port ${PUBLIC_PORT} does not allow Funnel in this tailnet (Funnel only on ${fports:-none})"
  fi

  srv="$(ts serve status --json 2>/dev/null)" || die "could not read 'tailscale serve status'"
  [[ -n "$srv" ]] || srv='{}'
  handlers="$($JQ -c --arg hp "$PUBLIC_HOSTPORT" '.Web[$hp].Handlers // empty' <<<"$srv")"
  want="$($JQ -cn --arg b "$BACKEND" '{"/": {"Proxy": $b}}')"
  funnel="$($JQ -r --arg hp "$PUBLIC_HOSTPORT" '(.AllowFunnel // {})[$hp] // false' <<<"$srv")"
  tcp="$($JQ -c --arg p "$PUBLIC_PORT" '(.TCP // {})[$p] // empty' <<<"$srv")"
  [[ "$funnel" != "true" ]] || die "Funnel (the public internet) is ON for ${PUBLIC_HOSTPORT}: the doorman cannot go there"
  if [[ -n "$handlers" ]]; then
    [[ "$handlers" == "$want" ]] || die "port ${PUBLIC_PORT} of tailscale serve is already used by another service (${handlers}); pick another port in the configuration"
    SERVE_DONE=1
    ok "tailscale serve already publishes ${PUBLIC_URL} → ${BACKEND} (tailnet only)"
  else
    [[ -z "$tcp" ]] || die "port ${PUBLIC_PORT} of tailscale serve is already taken (${tcp})"
    SERVE_DONE=0
    ok "port ${PUBLIC_PORT} is free in tailscale serve"
  fi

  # Local ports: free or already the service's
  local p uids svc_uid
  svc_uid="$(id -u "$SVC_USER" 2>/dev/null || echo none)"
  for p in "$API_PORT" "$BACKEND_PORT"; do
    uids="$(listener_uids "$p")"
    if [[ -n "$uids" && "$uids" != "$svc_uid" ]]; then
      die "local port ${p} is used by another process: $(listeners_desc "$p")"
    fi
  done
  if [[ $EUID -eq 0 ]]; then
    ok "local ports ${API_PORT} and ${BACKEND_PORT} free on 127.0.0.1 (or already the doorman's)"
  else
    ok "local ports ${API_PORT} and ${BACKEND_PORT}: without sudo only my own processes are visible (the install runs the full check)"
  fi

  local free_kb
  free_kb="$(df -k / | awk 'NR==2{print $4}')"
  [[ "$free_kb" -gt 3000000 ]] || die "not enough disk space (the Chrome and node copies take ~1 GB; 3 GB free required)"
  if [[ ! -x "$NODE_RT" ]]; then
    curl -fsI --max-time 15 https://nodejs.org/dist/ >/dev/null 2>&1 || die "cannot reach nodejs.org (needed to download node the first time)"
    ok "nodejs.org reachable (node is downloaded the first time)"
  fi
}

# ---- Check mode -------------------------------------------------------------------------------
if [[ "$MODE" == "check" ]]; then
  SERVE_DONE=0
  check_requirements
  step "1. What install-service-user.sh --apply --no-load would do (dry run)"
  /bin/bash "$INSTALL" --dry-run --no-load | sed 's/^/    /'
  step "2-6. What it would do next"
  plan "install ${CONFIG_SRC} as ${CONFIG_DST} (root:${SVC_USER} 640; backup if it changes)"
  plan "validate as ${SVC_USER}: sudo -u ${SVC_USER} env DOORMAN_CONFIG=${CONFIG_DST} ${NODE_RT} ${APP_DIR}/scripts/validate-config.js"
  plan "check owners and permissions of ${OPT_DIR}, /var/doorman, ${LOGS_DIR} and ${PLIST}"
  plan "headless Chrome + OCR test as the temporary LaunchDaemon ${TEST_LABEL} (user ${SVC_USER}, no GUI session); stops if it fails"
  plan "launchctl enable/bootstrap system/${LABEL}; launchctl print; ports ${API_PORT}/${BACKEND_PORT} owned by ${SVC_USER}; API without token → 401, with token → 200"
  if [[ "${SERVE_DONE}" == "1" ]]; then
    plan "tailscale serve: already set up; left alone"
  else
    plan "tailscale serve --bg --yes --https=${PUBLIC_PORT} ${BACKEND}   (tailnet only; never funnel)"
  fi
  plan "test ${PUBLIC_URL}/ from this Mac (403 or 404 = it reaches the doorman)"
  printf '\nNothing was changed. To apply:\n  sudo /bin/bash %s\n' "$SELF"
  exit 0
fi

# ---- Uninstall mode ---------------------------------------------------------------------------
if [[ "$MODE" == "uninstall" ]]; then
  step "Uninstall"
  if [[ -x "$TS_BIN" ]]; then
    srv="$(ts serve status --json 2>/dev/null || echo '{}')"; [[ -n "$srv" ]] || srv='{}'
    handlers="$($JQ -c --arg hp "$PUBLIC_HOSTPORT" '.Web[$hp].Handlers // empty' <<<"$srv" 2>/dev/null || true)"
    want="$($JQ -cn --arg b "$BACKEND" '{"/": {"Proxy": $b}}')"
    if [[ "$handlers" == "$want" ]]; then
      if ts_write serve --https="$PUBLIC_PORT" off >/dev/null 2>&1; then
        ok "tailscale serve: removed ${PUBLIC_URL} (other services untouched)"
      else
        warn "could not remove ${PUBLIC_URL} from tailscale serve; do it by hand: tailscale serve --https=${PUBLIC_PORT} off"
      fi
    elif [[ -n "$handlers" ]]; then
      warn "${PUBLIC_HOSTPORT} has another service (${handlers}); leaving it alone"
    else
      ok "tailscale serve: nothing of the doorman's was there"
    fi
  fi
  launchctl bootout "system/${TEST_LABEL}" >/dev/null 2>&1 || true
  /bin/bash "$INSTALL" --uninstall | sed 's/^/    /'
  ok "removed the service, the _doorman user, /opt/doorman, /var/doorman (remembered passwords included), the logs and the agent's token"
  printf '\nLeft behind (harmless; remove them by hand if you want): the port %s rule in the Tailscale policy and the doorman URL on your password manager items.\n' "$PUBLIC_PORT"
  exit 0
fi

# ---- Apply mode -------------------------------------------------------------------------------
printf 'Doorman: production install on %s (agent account: %s)\n' "$PUBLIC_HOST" "$HUMAN"
SERVE_DONE=0
check_requirements

step "1. _doorman user, code, own runtime, data and LaunchDaemon (not loaded)"
/bin/bash "$INSTALL" --apply --no-load 2>&1 | sed 's/^/    /'
[[ -x "$NODE_RT" && -x "$CHROME_RT_EXE" && -f "$PLIST" && -s "$TOKEN" ]] || die "the base install did not leave everything expected"
ok "base install ready (node $("$NODE_RT" --version), Chrome $(cat "${RUNTIME_DIR}/chrome.version"))"

step "2. Production configuration in ${CONFIG_DST}"
if [[ -f "$CONFIG_DST" ]] && cmp -s "$CONFIG_SRC" "$CONFIG_DST"; then
  ok "already up to date"
else
  if [[ -f "$CONFIG_DST" ]] && ! cmp -s "$CONFIG_EXAMPLE" "$CONFIG_DST"; then
    install -o root -g "$SVC_USER" -m 640 "$CONFIG_DST" "${CONFIG_DST}.previous"
    info "backup of the previous one: ${CONFIG_DST}.previous"
  fi
  install -S -o root -g "$SVC_USER" -m 640 "$CONFIG_SRC" "$CONFIG_DST"
  ok "installed (root:${SVC_USER} 640)"
fi

step "3. Validation as ${SVC_USER} and permissions"
sudo -u "$SVC_USER" env DOORMAN_CONFIG="$CONFIG_DST" "$NODE_RT" "${APP_DIR}/scripts/validate-config.js" | sed 's/^/    /'
bad="$(find "$OPT_DIR" ! -type l \( ! -user root -o -perm -0002 -o -perm -0020 \) -print 2>/dev/null | head -5 || true)"
[[ -z "$bad" ]] || die "files in ${OPT_DIR} are not owned by root or are writable by others: ${bad}"
[[ "$(stat -f '%Su:%Sg %Lp' "$CONFIG_DST")" == "root:${SVC_USER} 640" ]] || die "unexpected permissions on ${CONFIG_DST}"
[[ "$(stat -f '%Su:%Sg %Lp' "$TOKEN")" == "root:${SVC_USER} 640" ]] || die "unexpected permissions on ${TOKEN}"
[[ "$(stat -f '%Su %Lp' /var/doorman)" == "${SVC_USER} 700" ]] || die "unexpected permissions on /var/doorman"
# Remembered passwords (the service creates them the first time the owner ticks "Remember"): directory 700 and
# files 600, owned by _doorman.
REMEMBERED=/var/doorman/data/remembered
if [[ -d "$REMEMBERED" ]]; then
  [[ "$(stat -f '%Su %Lp' "$REMEMBERED")" == "${SVC_USER} 700" ]] || die "unexpected permissions on ${REMEMBERED}"
  bad="$(find "$REMEMBERED" -mindepth 1 \( ! -user "$SVC_USER" -o ! -type f -o -perm +0077 \) -print 2>/dev/null | head -3 || true)"
  [[ -z "$bad" ]] || die "unexpected permissions in ${REMEMBERED}: ${bad}"
  ok "remembered passwords: ${REMEMBERED} encrypted, ${SVC_USER} only (700/600)"
fi
[[ "$(stat -f '%Su %Lp' "$LOGS_DIR")" == "${SVC_USER} 700" ]] || die "unexpected permissions on ${LOGS_DIR}"
[[ "$(stat -f '%Su:%Sg %Lp' "$PLIST")" == "root:wheel 644" ]] || die "unexpected permissions on ${PLIST}"
cmp -s "$TOKEN" "${HUMAN_HOME}/.config/doorman/agent-token" || die "the agent's copy of the token does not match"
ok "all of ${OPT_DIR} belongs to root and nobody else can write it; data and logs ${SVC_USER} only; agent token in ~/.config/doorman (600)"

step "4. Test: headless Chrome + OCR as ${SVC_USER}, without a GUI session"
TMPD="$(mktemp -d /private/var/tmp/doorman-install.XXXXXX)"
TEST_PLIST="${TMPD}/${TEST_LABEL}.plist"
cp "$PLIST" "$TEST_PLIST"
$PLISTBUDDY -c "Set :Label ${TEST_LABEL}" \
  -c "Set :ProgramArguments:1 ${APP_DIR}/scripts/test-chrome-service.js" \
  -c "Set :KeepAlive false" \
  -c "Set :StandardOutPath ${TEST_LOG}" \
  -c "Set :StandardErrorPath ${TEST_LOG}" "$TEST_PLIST" >/dev/null
chown root:wheel "$TEST_PLIST"; chmod 644 "$TEST_PLIST"
plutil -lint "$TEST_PLIST" >/dev/null
launchctl bootout "system/${TEST_LABEL}" >/dev/null 2>&1 || true
rm -f "$TEST_LOG"
launchctl bootstrap system "$TEST_PLIST"
result=""
for i in $(seq 1 180); do
  result="$(grep -E '^TEST_(OK|FAILED)' "$TEST_LOG" 2>/dev/null | tail -1 || true)"
  [[ -n "$result" ]] && break
  if (( i % 5 == 0 )); then
    pr="$(launchctl print "system/${TEST_LABEL}" 2>/dev/null || true)"
    if [[ "$pr" == *"state = not running"* && "$pr" != *"last exit code = (never exited)"* && "$pr" == *"last exit code"* ]]; then
      sleep 1; result="$(grep -E '^TEST_(OK|FAILED)' "$TEST_LOG" 2>/dev/null | tail -1 || true)"; break
    fi
  fi
  sleep 1
done
pr="$(launchctl print "system/${TEST_LABEL}" 2>/dev/null | grep -E $'^\t(state|last exit code) =' | tr -s '\t ' ' ' | tr '\n' ';' || true)"
launchctl bootout "system/${TEST_LABEL}" >/dev/null 2>&1 || true
[[ -f "$TEST_LOG" ]] && sed 's/^/    /' "$TEST_LOG"
if [[ "$result" != TEST_OK* ]]; then
  [[ -n "$pr" ]] && info "launchd:${pr}"
  die "headless Chrome did NOT work as a service (${result:-no result after 3 min}). The doorman was not loaded. Log: ${TEST_LOG}"
fi
ok "Chrome starts, takes a screenshot and the OCR reads it, as a LaunchDaemon of ${SVC_USER}"

step "5. LaunchDaemon ${LABEL}"
launchctl enable "system/${LABEL}"
if launchctl print "system/${LABEL}" >/dev/null 2>&1; then
  launchctl bootout "system/${LABEL}" >/dev/null 2>&1 || true
  for i in $(seq 1 40); do launchctl print "system/${LABEL}" >/dev/null 2>&1 || break; sleep 0.5; done
  info "it was loaded: reloading it with the new code and configuration"
fi
svc_uid="$(id -u "$SVC_USER")"
for p in "$API_PORT" "$BACKEND_PORT"; do
  uids="$(listener_uids "$p")"
  [[ -z "$uids" ]] || die "local port ${p} is still taken (uid ${uids}: $(listeners_desc "$p")); not loading the service"
done
launchctl bootstrap system "$PLIST"
up=0
for i in $(seq 1 60); do
  if [[ "$(listener_uids "$BACKEND_PORT")" == "$svc_uid" && "$(listener_uids "$API_PORT")" == "$svc_uid" ]]; then up=1; break; fi
  sleep 0.5
done
launchctl print "system/${LABEL}" 2>/dev/null | grep -E $'^\t(state|pid|last exit code|program) =' | sed 's/^[[:space:]]*/    /' || true
[[ "$up" == "1" ]] || die "the service is not listening on ${API_PORT}/${BACKEND_PORT}. Check ${LOGS_DIR}/doorman.err.log"
ok "running as ${SVC_USER}, listening only on 127.0.0.1:${API_PORT} (API) and 127.0.0.1:${BACKEND_PORT} (approval)"
c="$(http_code "http://127.0.0.1:${API_PORT}/v1/health")"
[[ "$c" == "401" ]] || die "the API without a token answered ${c} (expected 401)"
c="$( { printf 'Authorization: Bearer '; cat "$TOKEN"; printf '\n'; } | curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H @- "http://127.0.0.1:${API_PORT}/v1/health" || true)"
[[ "$c" == "200" ]] || die "the API with the token answered ${c} (expected 200)"
c="$(http_code "${BACKEND}/" 5 -H "Host: other.example")"
[[ "$c" == "421" ]] || die "the approval page accepted a foreign Host (${c})"
c="$(http_code "${BACKEND}/" 5 -H "Host: ${PUBLIC_HOSTPORT}")"
[[ "$c" == "403" ]] || die "the approval page without a Tailscale login answered ${c} (expected 403)"
ok "API: without token 401, with token 200 · approval: foreign Host 421, no Tailscale login 403"

step "6. Tailscale serve (tailnet only, never funnel)"
if [[ "$SERVE_DONE" == "1" ]]; then
  ok "already published"
else
  ts_write serve --bg --yes --https="$PUBLIC_PORT" "$BACKEND" 2>&1 | sed 's/^/    /'
fi
srv="$(ts serve status --json 2>/dev/null || echo '{}')"; [[ -n "$srv" ]] || srv='{}'
handlers="$($JQ -c --arg hp "$PUBLIC_HOSTPORT" '.Web[$hp].Handlers // empty' <<<"$srv")"
want="$($JQ -cn --arg b "$BACKEND" '{"/": {"Proxy": $b}}')"
funnel="$($JQ -r --arg hp "$PUBLIC_HOSTPORT" '(.AllowFunnel // {})[$hp] // false' <<<"$srv")"
if [[ "$funnel" == "true" ]]; then
  ts_write funnel --https="$PUBLIC_PORT" off >/dev/null 2>&1 || true
  die "Funnel ended up ON for ${PUBLIC_HOSTPORT}; it was turned off. Check 'tailscale serve status' before going on"
fi
[[ "$handlers" == "$want" ]] || die "tailscale serve is not set up as expected (${handlers:-nothing})"
ok "${PUBLIC_URL} → ${BACKEND}, tailnet only (no Funnel)"
code="000"
for i in 1 2 3 4 5; do
  code="$(http_code "${PUBLIC_URL}/" 20)"
  [[ "$code" == "000" ]] || break
  sleep 3
done
case "$code" in
  404) ok "the public URL reaches the doorman with the right Host and the Tailscale login (${code})" ;;
  403) ok "the public URL reaches the doorman with the right Host (${code}: from this same Mac Tailscale doesn't add the login; from the phone it does)" ;;
  421) warn "the public URL arrived with another Host (421): add the real Host to approval.allowedHosts and run again" ;;
  *) warn "could not check the public URL from this Mac (code ${code}); try it from the phone" ;;
esac

step "7. Summary"
cat <<EOF
  Done. The doorman runs as a hidden service (_doorman) and starts with the Mac.
  · URL for the phone:    ${PUBLIC_URL}   (tailnet only, no Funnel)
  · Headless Chrome + OCR test without a GUI session: OK
  · Registered sites:     ${SITES}
  · Agent token:          ${HUMAN_HOME}/.config/doorman/agent-token (600)
  · Logs:                 ${LOGS_DIR}/ and /var/doorman/data/logs/ (no secrets)
  · Remembered passwords: /var/doorman/data/remembered (encrypted, ${SVC_USER} only) · history: ${PUBLIC_URL}/history
  Still to do by hand (README, "Production install"): the port ${PUBLIC_PORT} rule in the Tailscale
  policy, and the doorman URL in your password manager, with autofill limited to that exact host.
  Undo everything:  sudo /bin/bash ${SELF} --uninstall
EOF
if [[ ${#WARNINGS[@]} -gt 0 ]]; then
  printf '  Warnings:\n'
  for w in "${WARNINGS[@]}"; do printf '   ! %s\n' "$w"; done
fi
