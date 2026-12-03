#!/usr/bin/env python3
"""
audit_agent_framework.py

Defensive audit for the agent-framework supply chain incident on PyPI
(malicious versions 1.26.1 and 1.26.2; last known clean version: 1.26.0).

What it checks:
  1. lockfiles and requirements files that pin agent-framework to 1.26.1 / 1.26.2
  2. installed *.dist-info folders with those versions
  3. .pth files in site-packages / dist-packages that contain executable lines
     (the site module executes every line that starts with "import")

Recommended usage, from a clean machine against a mounted filesystem:
    python3 -I -S audit_agent_framework.py /mnt/image /path/to/project

  -S  does not import the site module: .pth files are NOT processed,
      so the audit does not execute any code that may have been planted.
  -I  isolated mode: ignores PYTHON* variables and the current directory.

The script uses only the standard library and does not modify anything.
Exit code: 0 = no findings, 1 = findings that need review.
"""

import hashlib
import os
import re
import sys
import sysconfig
from pathlib import Path

# Versions published maliciously on November 17, 2026
COMPROMISED_VERSIONS = {"1.26.1", "1.26.2"}

# Common and generally legitimate .pth files: they are still shown,
# but at INFO level. Always compare them against a known baseline.
COMMON_PTH = {"distutils-precedence.pth", "_virtualenv.pth"}

# Directories to skip during traversal (noise or excessive size)
EXCLUDED_DIRS = {".git", "node_modules", "__pycache__", ".tox", ".mypy_cache", "proc", "sys"}

# Supported lockfiles
LOCKFILES = {"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml"}

# Patterns for the "agent-framework" meta-package only (not agent-framework-core etc.)
# requirements.txt / constraints: agent-framework==1.26.1
RE_REQ = re.compile(r"^\s*agent[-_.]framework\s*===?\s*([0-9][^\s;#,]*)", re.I | re.M)
# uv.lock / poetry.lock / pdm.lock: name = "agent-framework" followed by version = "..."
RE_TOML = re.compile(r'name\s*=\s*"agent[-_.]framework"\s*\r?\nversion\s*=\s*"([^"]+)"', re.I)
# Pipfile.lock (JSON): "agent-framework": { ... "version": "==1.26.1" }
RE_PIPFILE = re.compile(r'"agent[-_.]framework"\s*:\s*\{[^}]*?"version"\s*:\s*"==([^"]+)"', re.I | re.S)
# Installed folder: agent_framework-1.26.1.dist-info
RE_DIST = re.compile(r"^agent[-_.]framework-([0-9][^-]*)\.dist-info$", re.I)

MAX_BYTES = 20 * 1024 * 1024  # do not read huge files

findings = []  # tuples (level, path, message)


def report(level, path, message):
    findings.append((level, str(path), message))


def read_text(path):
    """Reads a file as text without ever executing it; returns None if unreadable."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_lockfile(path):
    text = read_text(path)
    if text is None:
        return
    for regex in (RE_REQ, RE_TOML, RE_PIPFILE):
        for m in regex.finditer(text):
            version = m.group(1).strip()
            if version in COMPROMISED_VERSIONS:
                report("CRITICAL", path, f"agent-framework pinned to compromised version {version}")


def check_dist_info(dir_path, version):
    if version in COMPROMISED_VERSIONS:
        report("CRITICAL", dir_path,
               f"agent-framework {version} installed: isolate the host, rebuild it and rotate credentials")


def check_pth(path):
    text = read_text(path)
    if text is None:
        return
    # The site module executes lines that start with "import " or "import\t"
    executable_lines = [line for line in text.splitlines() if line.startswith(("import ", "import\t"))]
    if not executable_lines:
        return  # .pth that only adds paths: normal behaviour
    name = path.name
    common = name in COMMON_PTH or name.startswith("__editable__")
    level = "INFO" if common else "NEEDS REVIEW"
    preview = executable_lines[0][:100]
    report(level, path,
           f"{len(executable_lines)} executable line(s), sha256={sha256(path)[:16]}..., first line: {preview!r}")


def scan(root):
    root = Path(root)
    if not root.exists():
        print(f"[!] Path does not exist: {root}", file=sys.stderr)
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        folder = Path(dirpath)
        in_site = "site-packages" in dirpath or "dist-packages" in dirpath

        for d in dirnames:
            m = RE_DIST.match(d)
            if m:
                check_dist_info(folder / d, m.group(1))

        for f in filenames:
            p = folder / f
            if f.endswith(".pth") and in_site:
                check_pth(p)
            elif f in LOCKFILES or (f.startswith(("requirements", "constraints")) and f.endswith(".txt")):
                check_lockfile(p)


def default_paths():
    """Without arguments: site-packages of the current interpreter + current directory."""
    paths = {sysconfig.get_paths().get(k) for k in ("purelib", "platlib")}
    paths.add(os.getcwd())
    return [p for p in paths if p]


def main():
    roots = sys.argv[1:] or default_paths()
    for r in roots:
        print(f"[*] Scanning {r}")
        scan(r)

    if not findings:
        print("[OK] No compromised versions and no .pth files with executable lines found.")
        return 0

    order = {"CRITICAL": 0, "NEEDS REVIEW": 1, "INFO": 2}
    for level, path, message in sorted(findings, key=lambda x: order[x[0]]):
        print(f"[{level}] {path}\n    {message}")

    actionable = any(l != "INFO" for l, _, _ in findings)
    if actionable:
        print("\nNext steps: isolate the host, rebuild it from a clean base, "
              "pin agent-framework==1.26.0 and rotate all reachable credentials "
              "(Azure, Azure DevOps, GitHub Actions, OIDC federated identities).")
    return 1 if actionable else 0


if __name__ == "__main__":
    sys.exit(main())
