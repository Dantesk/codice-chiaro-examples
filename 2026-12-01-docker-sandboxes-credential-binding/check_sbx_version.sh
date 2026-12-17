#!/usr/bin/env bash
# Check whether the installed Docker Sandboxes (sbx) version is affected by CVE-2026-136998.
# Affected range (source: CVE record by Docker, CNA, published 2026-12-01): >= 0.43.0 and < 0.55.0
# Fixed version: 0.55.0
#
# Usage:
#   ./check_sbx_version.sh            # try to read the version from the CLI
#   ./check_sbx_version.sh 0.50.2     # pass the version manually ("v0.50.2" also works)
#
# Exit codes:
#   0 = not in the affected range
#   1 = affected version
#   2 = unknown (version could not be determined, or sbx not found in PATH)
#
# NOTE: "sbx version" is the command documented in the sbx release notes
# (its output also includes the build ID). "sbx --version" is NOT documented
# and is only tried as a fallback. The exact output format is not verified,
# so the version is read from the first line that contains "version" to avoid
# picking up other X.Y.Z numbers (e.g. a toolchain version). If the result
# looks wrong, pass the version manually.

set -euo pipefail

VULN_MIN="0.43.0"
FIXED="0.55.0"

# Extract the first X.Y.Z version number from arbitrary text (empty if none)
normalize_version() {
  printf '%s' "$1" | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true
}

# Return 0 if $1 >= $2. Compares X, Y and Z as numbers, in Bash only: "sort -V"
# is missing on some systems, and there an affected version would look safe.
version_ge() {
  local i a b
  IFS=. read -r -a a <<< "$1"
  IFS=. read -r -a b <<< "$2"
  for i in 0 1 2; do
    if (( 10#${a[i]} != 10#${b[i]} )); then
      (( 10#${a[i]} > 10#${b[i]} ))
      return
    fi
  done
}

if [ "${1:-}" != "" ]; then
  # Apply the same normalization to manual input (e.g. "v0.50.2" -> "0.50.2").
  # Invalid input (e.g. "abc") yields an empty VERSION and ends in the WARN branch.
  VERSION="$(normalize_version "$1")"
else
  if ! command -v sbx >/dev/null 2>&1; then
    echo "[WARN] sbx not found in PATH: check that it is not installed elsewhere."
    exit 2
  fi
  # Primary: documented "sbx version". Fallback: undocumented "sbx --version".
  RAW="$(sbx version 2>/dev/null || sbx --version 2>/dev/null || true)"
  # Keep only the first line mentioning "version"; fall back to the full output if none.
  VERSION_LINE="$(printf '%s\n' "$RAW" | grep -i 'version' | head -n1 || true)"
  if [ -z "$VERSION_LINE" ]; then
    VERSION_LINE="$RAW"
  fi
  VERSION="$(normalize_version "$VERSION_LINE")"
fi

if [ -z "${VERSION:-}" ]; then
  echo "[WARN] Unable to determine the sbx version. Please check manually."
  exit 2
fi

echo "Detected sbx version: $VERSION"

if version_ge "$VERSION" "$VULN_MIN" && ! version_ge "$VERSION" "$FIXED"; then
  echo "[VULNERABLE] $VERSION is in the range $VULN_MIN - <$FIXED (CVE-2026-136998)."
  echo "Recommended actions:"
  echo "  1. Update sbx to $FIXED or later"
  echo "  2. Review the approvals in credentials.yaml"
  echo "  3. Pin kits to a specific commit"
  echo "  4. Rotate API keys used with third-party kits that have changed"
  echo "  5. Scope API keys per sandbox (sbx secret set <service> --sandbox <name>)"
  exit 1
fi

echo "[OK] $VERSION is not in the affected range."
exit 0
