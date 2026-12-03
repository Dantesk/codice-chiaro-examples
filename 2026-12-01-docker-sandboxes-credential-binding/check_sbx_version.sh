#!/usr/bin/env bash
# Checks whether the Docker Sandboxes (sbx) version is vulnerable to CVE-2026-136998.
# Vulnerable range (source: The Hacker News, Dec 1, 2026): >= 0.43.0 and < 0.55.0
# Fixed version: 0.55.0
#
# Usage:
#   ./check_sbx_version.sh            # tries to read the version from the CLI
#   ./check_sbx_version.sh 0.50.2     # pass the version manually
#
# NOTE: check the Docker documentation for the exact command that prints the
# sbx version; here we try "sbx version" and "sbx --version".

set -euo pipefail

VULN_MIN="0.43.0"
FIXED="0.55.0"

# Returns 0 if $1 >= $2 (simple semver comparison using sort -V)
version_ge() {
  [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$2" ]
}

if [ "${1:-}" != "" ]; then
  VERSION="$1"
else
  if ! command -v sbx >/dev/null 2>&1; then
    echo "[INFO] sbx not found in PATH: no action required on this host."
    exit 0
  fi
  RAW="$(sbx version 2>/dev/null || sbx --version 2>/dev/null || true)"
  # Extract the first version number in X.Y.Z format
  VERSION="$(printf '%s' "$RAW" | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)"
fi

if [ -z "${VERSION:-}" ]; then
  echo "[WARN] Unable to determine the sbx version. Check it manually."
  exit 2
fi

echo "Detected sbx version: $VERSION"

if version_ge "$VERSION" "$VULN_MIN" && ! version_ge "$VERSION" "$FIXED"; then
  echo "[VULNERABLE] $VERSION is within the range $VULN_MIN – <$FIXED (CVE-2026-136998)."
  echo "Recommended actions:"
  echo "  1. Upgrade sbx to $FIXED or later"
  echo "  2. Review the approvals in credentials.yaml"
  echo "  3. Pin kits to a specific commit"
  echo "  4. Rotate API keys used with third-party kits that have changed"
  exit 1
fi

echo "[OK] $VERSION is not within the vulnerable range."
exit 0
