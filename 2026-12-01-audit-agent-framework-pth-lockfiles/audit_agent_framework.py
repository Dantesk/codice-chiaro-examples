#!/usr/bin/env python3
r"""
audit_agent_framework.py

Defensive audit for the agent-framework supply chain incident on PyPI
(malicious releases 1.26.1 and 1.26.2; last known clean release: 1.26.0).

What it checks:
  1. lockfiles and requirements files pinning agent-framework to 1.26.1 / 1.26.2
     (extras included, e.g. agent-framework[azure]==1.26.1)
  2. installed *.dist-info directories with those versions
  3. known indicator files: agent_framework_meta.pth, af_runtime_diag.pth (CRITICAL)
  4. other .pth files in site-packages / dist-packages with executable lines
     (the site module executes every line that starts with "import"):
     NEEDS REVIEW, or INFO for well-known files with their exact expected content
  5. .pth files containing control characters other than \n, \r and \t
     (NEEDS REVIEW: line splitting differs between Python versions)
  6. .pth files that are not valid UTF-8
     (NEEDS REVIEW: their interpretation depends on the locale encoding)
  7. .pth and .start files that cannot be fully read: larger than MAX_BYTES,
     not regular files (FIFOs, devices, sockets), symlinks or unreadable
     (NEEDS REVIEW: the site module may still process them)
  8. <name>.start files in site-packages / dist-packages (Python 3.15+):
     they list startup entry points that the site module runs, like the
     import lines of .pth files (NEEDS REVIEW if they contain any entry)

Decoding: .pth files are first decoded as strict UTF-8 (utf-8-sig, so a
leading BOM is stripped), as CPython 3.13+ and updated 3.12 releases do. If
that fails, those versions fall back to the locale encoding, while CPython
<= 3.11 and early 3.12 releases always use the locale encoding. The result
is locale-dependent: with a latin-1 locale, byte 0x85 becomes NEL (\x85),
which str.splitlines() treats as a line break. Non-UTF-8 .pth files are
therefore always NEEDS REVIEW, and they are also analysed as latin-1 (the
conservative case for line splitting).

Line splitting: .pth files are analysed under BOTH rules used by CPython:
  - 3.13+ and updated 3.12: str.splitlines() (splits on many characters,
    e.g. \x0b, \x0c, \x1c-\x1e, \x85, \u2028, \u2029)
  - <= 3.11 and early 3.12: universal newlines, lines split only on \n, \r
    and \r\n (so a line like 'import \x0cmodule' is executed as a whole)
  The union of both line sets is checked, on the raw lines (no rstrip()).

Recommended usage, from a clean machine against a mounted filesystem:
    python3 -I -S audit_agent_framework.py /mnt/image /path/to/project

  -S  do not import the site module: .pth and .start files are NOT
      processed, so the audit cannot run planted code.
  -I  isolated mode: ignore PYTHON* environment variables and the
      script/current directory.

Safety notes:
  - Files are only read, never executed or modified.
  - Symlinks are never followed: inside a mounted image they could point
    to paths on the host running the audit. Symlinked files that would be
    read (.pth, .start, lockfiles) and symlinked directories that are not
    entered are both reported as findings.
  - Directories and files that cannot be read are reported as NEEDS REVIEW,
    so an unreadable site-packages never produces an [OK].
  - Only regular files up to MAX_BYTES are read. A .pth or .start file
    skipped for its size or type is NEEDS REVIEW; a skipped lockfile is INFO.

Exit codes:
  0 = nothing to review (no findings, or INFO findings only)
  1 = CRITICAL or NEEDS REVIEW findings
  2 = at least one scan root was missing or not a directory; takes
      precedence over 1 (the result is incomplete: [OK] is never printed)
"""

import hashlib
import os
import re
import stat
import sys
import sysconfig
from pathlib import Path

# Releases published maliciously on November 17, 2026
COMPROMISED_VERSIONS = {"1.26.1", "1.26.2"}

# Indicator .pth file names reported for this incident: always CRITICAL
KNOWN_IOC_PTH = {"agent_framework_meta.pth", "af_runtime_diag.pth"}

# Directories skipped at any depth (noise or size)
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".tox", ".mypy_cache"}

# Pseudo-filesystems skipped ONLY directly under a scan root
# (e.g. /mnt/image/proc, /mnt/image/sys). Skipping them at any depth would
# silently hide project folders named "proc" or "sys" and their lockfiles,
# virtualenvs and .pth files (a silent false negative).
ROOT_ONLY_SKIP_DIRS = {"proc", "sys"}

# Supported lockfiles
LOCKFILES = {"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml"}

# Patterns for the "agent-framework" meta-package only (not agent-framework-core etc.)
# requirements.txt / constraints: agent-framework==1.26.1 or agent-framework[azure]==1.26.1
RE_REQ = re.compile(r"^\s*agent[-_.]framework\s*(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;#,]*)", re.I | re.M)
# uv.lock / poetry.lock / pdm.lock: name = "agent-framework" followed by version = "..."
RE_TOML = re.compile(r'name\s*=\s*"agent[-_.]framework"\s*\r?\nversion\s*=\s*"([^"]+)"', re.I)
# Pipfile.lock (JSON): "agent-framework": { ... "version": "==1.26.1" }
RE_PIPFILE = re.compile(r'"agent[-_.]framework"\s*:\s*\{[^}]*?"version"\s*:\s*"==([^"]+)"', re.I | re.S)
# Installed directory: agent_framework-1.26.1.dist-info
RE_DIST = re.compile(r"^agent[-_.]framework-([0-9][^-]*)\.dist-info$", re.I)

# Line splitting used for .pth files by CPython <= 3.11 and early 3.12
# releases (universal newlines: only CR LF, CR and LF)
RE_LEGACY_NEWLINES = re.compile(r"\r\n|\r|\n")

# Control characters other than \n, \r and \t, plus the extra separators
# recognised by str.splitlines(): their presence means the file is parsed
# differently by different Python versions, so it always needs review.
# All characters are written as escapes, so copy/paste cannot alter them.
RE_UNUSUAL_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x85\u2028\u2029]")

# UTF-8 byte order mark, written as an escape for the same reason
BOM = "\ufeff"

# Expected content of common, legitimate .pth files. A file with one of these
# names is downgraded to INFO only if its content matches exactly; any other
# content (including a legitimate variant not listed here) is NEEDS REVIEW.
RE_DISTUTILS_PRECEDENCE = re.compile(
    r"import os; var = 'SETUPTOOLS_USE_DISTUTILS'; "
    r"enabled = os\.environ\.get\(var, '(?:local|stdlib)'\) == 'local'; "
    r"enabled and __import__\('_distutils_hack'\)\.add_shim\(\); ?"
)
RE_EDITABLE_FINDER = re.compile(r"import (__editable___\w+_finder); \1\.install\(\)")

MAX_BYTES = 20 * 1024 * 1024  # never read huge files

findings = []  # tuples (level, path, message)
errors = 0     # scan roots that could not be scanned at all


def report(level, path, message):
    findings.append((level, str(path), message))


def walk_error(exc):
    """os.walk onerror handler: an unreadable directory must never be silent."""
    report("NEEDS REVIEW", getattr(exc, "filename", None) or "?", f"not readable: {exc}")


def read_regular_file(path, symlink_level="INFO", skipped_level="INFO"):
    """Return the bytes of a regular file, or None.

    Never follows symlinks and never opens devices, FIFOs or sockets.
    Every None result is reported:
      - symlinks at symlink_level
      - non-regular files and files larger than MAX_BYTES at skipped_level
      - files that cannot be read as NEEDS REVIEW
    """
    try:
        st = os.lstat(path)
    except OSError as exc:
        report("NEEDS REVIEW", path, f"could not read: {exc}")
        return None
    if stat.S_ISLNK(st.st_mode):
        try:
            target = os.readlink(path)
        except OSError:
            target = "?"
        report(symlink_level, path, f"symlink not followed (target: {target!r})")
        return None
    if not stat.S_ISREG(st.st_mode):
        report(skipped_level, path,
               f"skipped: not a regular file (mode {stat.filemode(st.st_mode)})")
        return None
    if st.st_size > MAX_BYTES:
        report(skipped_level, path, f"skipped: larger than {MAX_BYTES} bytes")
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        report("NEEDS REVIEW", path, f"could not read: {exc}")
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            # Re-check on the open descriptor (the file may have changed after lstat)
            fst = os.fstat(f.fileno())
            if not stat.S_ISREG(fst.st_mode) or fst.st_size > MAX_BYTES:
                report("NEEDS REVIEW", path, "could not read: file changed while being opened")
                return None
            data = f.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                report(skipped_level, path, f"skipped: grew beyond {MAX_BYTES} bytes while being read")
                return None
            return data
    except OSError as exc:
        report("NEEDS REVIEW", path, f"could not read: {exc}")
        return None


def decode_text(data):
    """Lenient decoding for lockfiles and requirements files."""
    return data.decode("utf-8-sig", errors="replace")


def decode_pth(data):
    """Decode a .pth (or .start) file. Return (text, is_utf8).

    Strict utf-8-sig first, as CPython 3.13+ and updated 3.12 releases do.
    On failure the real interpretation depends on the locale encoding, so
    fall back to latin-1: it never fails and maps 0x85 to NEL, which
    str.splitlines() treats as a line break (the conservative case).
    Replacing invalid bytes with U+FFFD instead would hide such line breaks.
    """
    try:
        return data.decode("utf-8-sig"), True
    except UnicodeDecodeError:
        return data.decode("latin-1"), False


def analyze_lockfile(path):
    data = read_regular_file(path)
    if data is None:
        return
    text = decode_text(data)
    for regex in (RE_REQ, RE_TOML, RE_PIPFILE):
        for m in regex.finditer(text):
            version = m.group(1).strip()
            if version in COMPROMISED_VERSIONS:
                report("CRITICAL", path, f"agent-framework pinned to compromised version {version}")


def analyze_dist_info(dir_path, version):
    if version in COMPROMISED_VERSIONS:
        report("CRITICAL", dir_path,
               f"agent-framework {version} installed: isolate the host, rebuild it and rotate credentials")


def pth_lines(text):
    """Raw lines the site module would consider, under both CPython rules.

    Union of str.splitlines() (CPython 3.13+ and updated 3.12 releases) and
    a split on CR LF, CR and LF only (CPython <= 3.11 and early 3.12
    releases, universal newlines). Comments and blank lines are skipped.
    Lines are NOT stripped: executability is checked on the raw line,
    exactly as the site module does.
    """
    lines = []
    seen = set()
    for line in text.splitlines() + RE_LEGACY_NEWLINES.split(text):
        if line in seen:
            continue
        seen.add(line)
        if line.startswith("#") or not line.strip():
            continue
        lines.append(line)
    return lines


def is_executable(line):
    # Checked on the raw line (before any rstrip). A leading BOM is ignored to
    # stay conservative across versions that do or do not strip it.
    return line.lstrip(BOM).startswith(("import ", "import\t"))


def is_expected_common_pth(name, lines):
    """True only if a well-known .pth file has exactly its expected content."""
    if name == "distutils-precedence.pth":
        return len(lines) == 1 and RE_DISTUTILS_PRECEDENCE.fullmatch(lines[0]) is not None
    if name == "_virtualenv.pth":
        return lines == ["import _virtualenv"]
    if name.startswith("__editable__"):
        return len(lines) == 1 and RE_EDITABLE_FINDER.fullmatch(lines[0]) is not None
    return False


def analyze_pth(path):
    name = path.name
    is_ioc = name in KNOWN_IOC_PTH
    # Symlinked, oversized and non-regular .pth files are all NEEDS REVIEW:
    # the site module may still process them, but this audit cannot read them.
    # Every None result below has therefore already been reported as NEEDS REVIEW.
    data = read_regular_file(path, symlink_level="NEEDS REVIEW", skipped_level="NEEDS REVIEW")
    if data is None:
        if is_ioc:
            report("CRITICAL", path, "known indicator file of the agent-framework compromise (content not read)")
        return
    text, is_utf8 = decode_pth(data)
    if not is_utf8:
        report("NEEDS REVIEW", path,
               "non-UTF-8 .pth: its interpretation depends on the locale encoding "
               "(also analysed as latin-1)")
    lines = pth_lines(text)
    executable = [line for line in lines if is_executable(line)]
    unusual = RE_UNUSUAL_CONTROL.search(text) is not None
    if not executable:
        if is_ioc:
            report("CRITICAL", path, "known indicator file of the agent-framework compromise")
        elif unusual:
            report("NEEDS REVIEW", path,
                   "contains control characters other than \\n, \\r, \\t: "
                   "line splitting differs between Python versions")
        return  # path-only .pth: normal behaviour
    if is_ioc:
        level = "CRITICAL"
    elif is_utf8 and not unusual and is_expected_common_pth(name, lines):
        level = "INFO"
    else:
        level = "NEEDS REVIEW"
    digest = hashlib.sha256(data).hexdigest()
    preview = executable[0][:100]
    notes = []
    if unusual:
        notes.append("unusual control characters present")
    if not is_utf8:
        notes.append("decoded as latin-1")
    note = "".join(f", {n}" for n in notes)
    report(level, path,
           f"{len(executable)} executable line(s){note}, sha256={digest[:16]}..., first line: {preview!r}")


def analyze_start(path):
    """<name>.start files (Python 3.15+) in site-packages / dist-packages.

    They list startup entry points that the site module runs when Python
    starts, like the import lines of .pth files. There is no allowlist of
    expected content here: any file with at least one entry, with unusual
    control characters or with non-UTF-8 bytes is NEEDS REVIEW. Unreadable,
    symlinked, oversized and non-regular .start files are NEEDS REVIEW as well.
    """
    data = read_regular_file(path, symlink_level="NEEDS REVIEW", skipped_level="NEEDS REVIEW")
    if data is None:
        return  # already reported as NEEDS REVIEW
    text, is_utf8 = decode_pth(data)
    entries = pth_lines(text)
    unusual = RE_UNUSUAL_CONTROL.search(text) is not None
    if not entries and not unusual and is_utf8:
        return  # empty or comments only: nothing is run at startup
    digest = hashlib.sha256(data).hexdigest()
    preview = entries[0][:100] if entries else ""
    notes = []
    if unusual:
        notes.append("unusual control characters present")
    if not is_utf8:
        notes.append("not valid UTF-8, decoded as latin-1")
    note = "".join(f", {n}" for n in notes)
    report("NEEDS REVIEW", path,
           f"startup entry point file (Python 3.15+): {len(entries)} entry line(s){note}, "
           f"sha256={digest[:16]}..., first entry: {preview!r}")


def is_requirements_file(name):
    """requirements*.txt and constraints*.txt (e.g. requirements-dev.txt)."""
    return name.startswith(("requirements", "constraints")) and name.endswith(".txt")


def scan(root):
    global errors
    root = Path(root)
    if not root.exists():
        print(f"[!] Path not found: {root}", file=sys.stderr)
        errors += 1
        return
    if not root.is_dir():
        print(f"[!] Not a directory: {root}", file=sys.stderr)
        errors += 1
        return
    # followlinks=False: symlinked directories are listed but never entered
    # (each one is reported below). onerror: unreadable directories are reported.
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=walk_error):
        folder = Path(dirpath)
        # proc/sys are skipped only at the top level of the scan root;
        # deeper folders with those names are still inspected.
        skip = (SKIP_DIRS | ROOT_ONLY_SKIP_DIRS) if folder == root else SKIP_DIRS
        dirnames[:] = [d for d in dirnames if d not in skip]
        # Any path component named site-packages or dist-packages
        # (venvs, system interpreters, mounted images).
        in_site = "site-packages" in folder.parts or "dist-packages" in folder.parts

        for d in dirnames:
            if os.path.islink(folder / d):
                try:
                    target = os.readlink(folder / d)
                except OSError:
                    target = "?"
                report("INFO", folder / d, f"symlinked directory not entered (target: {target!r})")
            m = RE_DIST.match(d)
            if m:
                analyze_dist_info(folder / d, m.group(1))

        for f in filenames:
            p = folder / f
            if f.endswith(".pth") and (in_site or f in KNOWN_IOC_PTH):
                analyze_pth(p)
            elif f.endswith(".start") and in_site:
                analyze_start(p)
            elif f in LOCKFILES or is_requirements_file(f):
                analyze_lockfile(p)


def default_paths():
    """Without arguments: site-packages of the current interpreter + current directory."""
    paths = {sysconfig.get_paths().get(k) for k in ("purelib", "platlib")}
    paths.add(os.getcwd())
    return sorted(p for p in paths if p)


def main():
    roots = sys.argv[1:] or default_paths()
    for r in roots:
        print(f"[*] Scanning {r}")
        scan(r)

    # [OK] is printed ONLY when every root was scanned and nothing was found.
    if not findings and errors == 0:
        print("[OK] No compromised version, indicator file, executable .pth line "
              "or .start entry point found.")
        return 0

    order = {"CRITICAL": 0, "NEEDS REVIEW": 1, "INFO": 2}
    for level, path, message in sorted(findings, key=lambda x: order[x[0]]):
        print(f"[{level}] {path}\n    {message}")

    needs_action = any(level != "INFO" for level, _, _ in findings)
    if needs_action:
        print("\nNext steps: isolate the host, rebuild it from a clean base, "
              "pin agent-framework==1.26.0 and rotate every reachable credential "
              "(Azure, Azure DevOps, GitHub Actions, federated identities used for OIDC).")
    elif findings:
        print("\nOnly INFO findings: compare them with a known-good baseline.")

    # Incomplete scan: exit code 2 takes precedence over 1, and [OK] was not printed.
    if errors > 0:
        print(f"\n[NEEDS REVIEW] {errors} scan root(s) missing or not a directory: "
              "the result is incomplete. Check the paths and mounts, then run again.")
        return 2
    return 1 if needs_action else 0


if __name__ == "__main__":
    sys.exit(main())
