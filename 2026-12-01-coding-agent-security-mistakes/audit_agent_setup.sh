#!/usr/bin/env bash
# audit_agent_setup.sh
# READ-ONLY audit of an AI coding agent setup.
# It changes nothing and never prints the value of any secret it finds.
# Usage: bash audit_agent_setup.sh [project_dir]

set -u
PROJECT_DIR="${1:-.}"
WARN=0

ok()   { echo "[OK]      $*"; }
warn() { echo "[WARNING] $*"; WARN=$((WARN+1)); }
info() { echo "[INFO]    $*"; }

# Compare two semver versions: returns 0 if $1 >= $2
version_ge() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

echo "== 1) Services listening on all interfaces =="
# An MCP endpoint or an agent control interface should listen
# only on 127.0.0.1 / ::1, not on 0.0.0.0 or '*'.
if command -v ss >/dev/null 2>&1; then
  LISTEN=$(ss -ltnpH 2>/dev/null | awk '{print $4, $6}')
elif command -v lsof >/dev/null 2>&1; then
  LISTEN=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1 {print $9, $1}')
else
  LISTEN=""
  info "Neither ss nor lsof is available: check skipped"
fi
EXPOSED=$(echo "$LISTEN" | grep -E '^(0\.0\.0\.0|\*|\[::\]|:::)' || true)
if [ -n "$EXPOSED" ]; then
  warn "Processes listening on all interfaces (make sure they are not agents or MCP servers):"
  echo "$EXPOSED" | sed 's/^/          /'
else
  ok "No TCP service listening on 0.0.0.0 / ::"
fi

echo
echo "== 2) Files with secrets in the agent's working directory =="
# The agent reads the project folder: plaintext .env files are within easy reach.
ENV_FILES=$(find "$PROJECT_DIR" -maxdepth 4 -type f \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name 'id_rsa*' \) \
  -not -path '*/node_modules/*' -not -name '*.example' 2>/dev/null)
if [ -n "$ENV_FILES" ]; then
  warn "Potentially sensitive files found (move them to a secret manager or deny the agent read access):"
  echo "$ENV_FILES" | sed 's/^/          /'
else
  ok "No .env file or private key found in the project"
fi

# Check that the project's Claude Code settings contain deny rules
SETTINGS="$PROJECT_DIR/.claude/settings.json"
if [ -f "$SETTINGS" ]; then
  if grep -q '"deny"' "$SETTINGS"; then
    ok "Deny rules present in .claude/settings.json"
  else
    warn "No deny rules in .claude/settings.json"
  fi
else
  info "No .claude/settings.json in the project"
fi

echo
echo "== 3) Tokens passed as CLI arguments (shell history) =="
# Look for typical token patterns. Print ONLY the file and line number.
PATTERNS='(sk-ant-|sk-[A-Za-z0-9]{20}|ghp_|github_pat_|AKIA[0-9A-Z]{16}|xox[bp]-|--token[= ]|Authorization: Bearer)'
for H in "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.local/share/fish/fish_history"; do
  [ -f "$H" ] || continue
  LINES=$(grep -nE "$PATTERNS" "$H" 2>/dev/null | cut -d: -f1 | tr '\n' ' ')
  if [ -n "$LINES" ]; then
    warn "Possible tokens in $H at lines: $LINES"
    echo "          -> rotate the tokens and remove those lines; use stdin instead, e.g. 'claude mcp add-json <name> - < config.json'"
  else
    ok "No token patterns in $H"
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
  # Without an explicit defaultMode, on some providers the session may start in auto mode
  if [ -f "$SETTINGS" ] && grep -q '"defaultMode"' "$SETTINGS"; then
    ok "permissions.defaultMode set explicitly"
  else
    warn "permissions.defaultMode not set: define it if you want explicit confirmations"
  fi
fi
if command -v codex >/dev/null 2>&1; then
  XV=$(codex --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
  if [ -n "$XV" ] && version_ge "$XV" "0.170.0"; then
    ok "Codex CLI $XV (>= 0.170.0: fix for sandbox restrictions in child threads)"
  else
    warn "Codex CLI ${XV:-unknown}: upgrade to at least 0.170.0"
  fi
fi

echo
echo "== 5) Execution isolation =="
# Heuristic: check whether the script is running inside a container.
if [ -f /.dockerenv ] || grep -qaE '(docker|containerd|kubepods|lxc)' /proc/1/cgroup 2>/dev/null; then
  ok "Container execution detected"
else
  warn "No container detected: consider a container/VM with egress restricted to an allowlist"
fi

echo
echo "Total warnings: $WARN"
exit 0
