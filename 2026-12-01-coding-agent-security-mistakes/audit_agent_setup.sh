#!/usr/bin/env bash
# audit_agent_setup.sh
# READ-ONLY audit of an AI coding agent setup.
# It changes nothing and never prints the value of any secret it finds.
# Usage: bash audit_agent_setup.sh [project_dir]
#
# Run it WITHOUT sudo. Under sudo many Linux distros set HOME=/root and
# reset PATH: settings and history would be read from root's home and
# 'claude'/'codex' might not be found. If you want to see listening
# processes of other users, run 'sudo ss -ltnp' (Linux) or
# 'sudo lsof -nP -iTCP -sTCP:LISTEN' (macOS) separately.

set -u
PROJECT_DIR="${1:-.}"
WARN=0

# Home directory of the real user, even if the script is run via sudo.
REAL_USER="${SUDO_USER:-${USER:-$(id -un)}}"
USER_HOME=$(eval echo "~${REAL_USER}")

ok()   { echo "[OK]      $*"; }
warn() { echo "[WARNING] $*"; WARN=$((WARN+1)); }
info() { echo "[INFO]    $*"; }

if [ -n "${SUDO_USER:-}" ]; then
  info "Running under sudo: settings and history are read from $USER_HOME, but 'claude'/'codex' may not be in root's PATH. Prefer running without sudo"
fi

# Compare two semver strings: returns 0 if $1 >= $2
version_ge() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

# Claude Code settings files, from LOWEST to HIGHEST precedence.
# Managed settings (set by IT) override everything else.
# Note: only local JSON files are listed here. Server-managed settings
# (claude.ai console), MDM profiles, --settings, --permission-mode and
# CLAUDE_CONFIG_DIR are NOT covered by this script.
SETTINGS_FILES=(
  "$USER_HOME/.claude/settings.json"
  "$PROJECT_DIR/.claude/settings.json"
  "$PROJECT_DIR/.claude/settings.local.json"
  "/Library/Application Support/ClaudeCode/managed-settings.json"
  "/etc/claude-code/managed-settings.json"
)

# Returns 0 if the file's permissions.deny array contains at least one Read(...) rule.
has_read_deny() {
  local f="$1"
  if command -v jq >/dev/null 2>&1; then
    jq -e '[.permissions.deny[]? | select(type == "string" and startswith("Read("))] | length > 0' "$f" >/dev/null 2>&1
  elif command -v python3 >/dev/null 2>&1; then
    python3 -I - "$f" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as fh:
        data = json.load(fh)
except Exception:
    sys.exit(1)
# a valid JSON file that is not an object (or a "permissions" that is not one) means: no deny rules
perms = data.get("permissions") if isinstance(data, dict) else None
deny = perms.get("deny") if isinstance(perms, dict) else None
deny = deny if isinstance(deny, list) else []
sys.exit(0 if any(isinstance(r, str) and r.startswith("Read(") for r in deny) else 1)
PY
  else
    # Fallback: flatten the file and look for a Read( entry inside the deny array
    tr -d '\n' < "$f" | grep -qE '"deny"[[:space:]]*:[[:space:]]*\[[^]]*"Read\('
  fi
}

# Prints the defaultMode value declared in a settings file (empty if missing).
# Reads permissions.defaultMode only (not a "defaultMode" key elsewhere in the file):
# jq first, then python3; a plain grep is the last resort for files neither can parse.
get_default_mode() {
  if command -v jq >/dev/null 2>&1 && jq -e . "$1" >/dev/null 2>&1; then
    jq -r 'if type == "object" and (.permissions | type) == "object" then (.permissions.defaultMode // empty) else empty end' "$1" 2>/dev/null
  elif command -v python3 >/dev/null 2>&1; then
    python3 -I - "$1" <<'PY' 2>/dev/null
import json, sys
try:
    with open(sys.argv[1]) as fh:
        data = json.load(fh)
except Exception:
    sys.exit(0)
perms = data.get("permissions") if isinstance(data, dict) else None
mode = perms.get("defaultMode") if isinstance(perms, dict) else None
if isinstance(mode, str):
    print(mode)
PY
  else
    grep -oE '"defaultMode"[[:space:]]*:[[:space:]]*"[A-Za-z]+"' "$1" 2>/dev/null \
      | head -n1 | sed -E 's/.*"([A-Za-z]+)"$/\1/'
  fi
}

echo "== 1) Services listening on all interfaces =="
# An MCP endpoint or an agent control interface should listen only on
# 127.0.0.1 / ::1, never on 0.0.0.0 or '*'.
if [ "$(id -u)" -ne 0 ]; then
  info "Running without root: processes of other users may be missing or unnamed (for the full picture run 'sudo ss -ltnp' (Linux) or 'sudo lsof -nP -iTCP -sTCP:LISTEN' (macOS) separately; do not run this whole script with sudo)"
fi
LISTEN_TOOL=1
LISTEN=""
if command -v ss >/dev/null 2>&1; then
  # No -H flag: it is missing in older iproute2 versions. Skip the header with awk instead.
  if SS_OUT=$(ss -ltnp 2>/dev/null); then
    LISTEN=$(printf '%s\n' "$SS_OUT" | awk 'NR>1 {print $4, $6}')
  else
    LISTEN_TOOL=0
    info "'ss -ltnp' failed: check skipped (no result, not a pass)"
  fi
elif command -v lsof >/dev/null 2>&1; then
  # lsof exits with 1 when nothing matches: that is a valid empty result, not a failure.
  LISTEN=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1 {print $9, $1}')
else
  LISTEN_TOOL=0
  info "Neither ss nor lsof available: check skipped (no result, not a pass)"
fi
# if nothing could be checked, never print [OK]
if [ "$LISTEN_TOOL" -eq 1 ]; then
  EXPOSED=$(echo "$LISTEN" | grep -E '^(0\.0\.0\.0|\*|\[::\]|:::)' || true)
  if [ -n "$EXPOSED" ]; then
    warn "Processes listening on all interfaces (make sure none is an agent or MCP server):"
    echo "$EXPOSED" | sed 's/^/          /'
  else
    ok "No visible TCP service listening on 0.0.0.0 / ::"
  fi
fi

echo
echo "== 2) Secret files in the agent's working directory =="
# The agent reads the project directory: plaintext .env files and private keys
# are within reach. Public keys (*.pub) are not secrets and are excluded.
ENV_FILES=$(find "$PROJECT_DIR" -maxdepth 4 -type f \
  \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name 'id_rsa*' -o -name 'id_ed25519*' \) \
  -not -name '*.pub' -not -name '*.example' -not -path '*/node_modules/*' 2>/dev/null)
if [ -n "$ENV_FILES" ]; then
  warn "Potentially sensitive files found (move them to a secret manager or deny the agent read access):"
  echo "$ENV_FILES" | sed 's/^/          /'
else
  ok "No .env file or private key found in the project"
fi

# Check every Claude Code settings file for at least one Read(...) deny rule.
# Note: Read deny rules cover built-in file tools and recognized shell commands
# (cat, head, sed...), but not e.g. grep -r or scripts that open files
# themselves. Use a sandbox to cover the shell too.
FOUND_SETTINGS=0
FOUND_READ_DENY=0
for S in "${SETTINGS_FILES[@]}"; do
  [ -f "$S" ] || continue
  FOUND_SETTINGS=1
  if has_read_deny "$S"; then
    ok "Read(...) deny rules found in $S"
    FOUND_READ_DENY=1
  fi
done
if [ "$FOUND_SETTINGS" -eq 0 ]; then
  warn "No local Claude Code settings file found: no deny rules are configured locally"
elif [ "$FOUND_READ_DENY" -eq 0 ]; then
  warn "No Read(...) deny rule in any local settings file (an empty deny array does not count)"
fi

echo
echo "== 3) Tokens passed as CLI arguments (shell history) =="
# Look for typical token patterns. Print ONLY the file and line numbers.
# The Authorization pattern also matches inline JSON such as
# "Authorization":"Bearer ..." (e.g. 'claude mcp add-json' with a JSON argument).
# -a forces text mode: zsh history contains 'metafied' bytes for non-ASCII
# characters, and without -a grep may treat it as binary and print nothing.
PATTERNS='(sk-ant-|sk-[A-Za-z0-9_-]{20}|ghp_|github_pat_|AKIA[0-9A-Z]{16}|xox[bp]-|--token[= ]|[Aa]uthorization"?[[:space:]]*:[[:space:]]*"?Bearer|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]"?[[:space:]]*[:=])'
for H in "$USER_HOME/.bash_history" "$USER_HOME/.zsh_history" "$USER_HOME/.local/share/fish/fish_history"; do
  [ -f "$H" ] || continue
  LINES=$(grep -anE "$PATTERNS" "$H" 2>/dev/null | cut -d: -f1 | tr '\n' ' ')
  if [ -n "$LINES" ]; then
    warn "Possible tokens in $H at lines: $LINES"
    echo "          -> rotate the tokens and remove those lines; use stdin, e.g. 'claude mcp add-json <name> - < config.json'"
  else
    ok "No token pattern found in $H"
  fi
done

echo
echo "== 4) Minimum versions and approval mode =="
if command -v claude >/dev/null 2>&1; then
  CV=$(claude --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
  if [ -n "$CV" ] && version_ge "$CV" "2.1.327"; then
    ok "Claude Code $CV (>= 2.1.327: mcp add-json from stdin available)"
  else
    warn "Claude Code ${CV:-unknown}: upgrade to at least 2.1.327"
  fi

  # Declared defaultMode: the highest-precedence LOCAL settings file that sets it wins.
  # This is not necessarily the effective value: server-managed settings, MDM
  # profiles, --settings, --permission-mode and CLAUDE_CONFIG_DIR are not read here.
  # 'auto' and 'bypassPermissions' have no effect in project or local
  # settings (.claude/settings.json, .claude/settings.local.json): skip them there.
  # If bypassPermissions is ignored and nothing else is set, the session
  # starts in Manual mode.
  # Without a value, interactive sessions start in auto mode where the model supports it
  # (non-interactive 'claude -p' and the SDK start in manual/default mode).
  # 'dontAsk' auto-denies every tool call that would otherwise prompt: only allowlisted
  # actions and actions that need no approval (reads in the working directory,
  # read-only Bash) run.
  # 'acceptEdits' auto-approves file
  # edits and file commands (rm, mv, cp, sed...) without asking.
  # 'manual' is an alias of 'default', accepted on the command line and in settings files.
  # 'plan': with auto mode available (useAutoModeDuringPlan, on by default) the
  # classifier approves shell commands without asking, so it is reported, not passed.
  MODE=""
  MODE_SRC=""
  BYPASS_IGNORED=0
  for S in "${SETTINGS_FILES[@]}"; do
    [ -f "$S" ] || continue
    M=$(get_default_mode "$S")
    [ -n "$M" ] || continue
    case "$S" in
      "$PROJECT_DIR"/.claude/*)
        case "$M" in
          auto|bypassPermissions)
            info "defaultMode = $M in $S is ignored (not allowed in project/local settings)"
            if [ "$M" = "bypassPermissions" ]; then
              BYPASS_IGNORED=1
            fi
            continue ;;
        esac ;;
    esac
    MODE="$M"; MODE_SRC="$S"
  done
  case "$MODE" in
    default|manual|dontAsk)
      ok "permissions.defaultMode = $MODE (declared in $MODE_SRC)" ;;
    plan)
      info "permissions.defaultMode = plan (declared in $MODE_SRC): with auto mode available, classifier-approved commands run without asking (to disable it, set useAutoModeDuringPlan to false in your user settings and verify with /status)" ;;
    auto|bypassPermissions|acceptEdits)
      warn "permissions.defaultMode = $MODE (declared in $MODE_SRC): actions can run without explicit confirmation" ;;
    "")
      if [ "$BYPASS_IGNORED" -eq 1 ]; then
        info "bypassPermissions ignored: session starts in Manual mode"
      elif grep -qsE '"disableAutoMode"[[:space:]]*:[[:space:]]*"disable"' "${SETTINGS_FILES[@]}"; then
        ok "auto mode disabled (disableAutoMode): sessions do not start in auto mode"
      else
        warn "permissions.defaultMode not set in local settings files: interactive sessions may start in auto mode with supported models; set it to \"default\" if you want explicit confirmations"
      fi ;;
    *)
      info "permissions.defaultMode = $MODE (declared in $MODE_SRC): check its behavior in the docs for your version" ;;
  esac
  info "Local files only: MDM profiles, server-managed settings and command-line flags may override this. In VS Code set claudeCode.initialPermissionMode to \"default\" in the extension's user settings (it takes precedence over the last mode you chose and over ~/.claude/settings.json). Run /status inside Claude Code to see the effective configuration"
fi
if command -v codex >/dev/null 2>&1; then
  XV=$(codex --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
  if [ -n "$XV" ] && version_ge "$XV" "0.170.0"; then
    ok "Codex CLI $XV (>= 0.170.0: sandbox restrictions fixed for child threads)"
  else
    warn "Codex CLI ${XV:-unknown}: upgrade to at least 0.170.0"
  fi
fi

echo
echo "== 5) Execution isolation =="
# Heuristic only: with cgroup v2 /proc/1/cgroup may just contain '0::/',
# and on macOS /proc does not exist (this check then only describes the host).
if [ -f /.dockerenv ] || [ -f /run/.containerenv ] \
   || grep -qaE '(docker|containerd|kubepods|lxc|libpod)' /proc/1/cgroup 2>/dev/null; then
  ok "Running inside a container"
else
  info "Heuristic: no container detected. If the agent runs on the host, consider a container/VM with egress limited to an allowlist"
fi

echo
echo "Total warnings: $WARN"
exit 0
