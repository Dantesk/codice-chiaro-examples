#!/usr/bin/env python3
"""
audit_agent_deps.py - Defensive check related to the agent-framework incident (PyPI, 2026-11-17).

What it does:
  1. looks for the agent-framework package in the site-packages directories of the
     target environment and flags the compromised versions (1.26.1, 1.26.2);
  2. flags the .pth file names reported for this incident
     (agent_framework_meta.pth, af_runtime_diag.pth);
  3. lists every other .pth file that contains executable lines (lines starting with
     "import"), and any *.start file (startup entry points, Python 3.15+). Python runs
     them at every interpreter startup - including when pip itself runs - even if the
     package is never imported. Many .pth files are
     legitimate (setuptools, editable installs, virtualenv): the script does not judge
     them, it lists them for manual review.
     Files are decoded with "utf-8-sig", like site.py does since Python 3.13, so a
     leading BOM cannot hide an executable first line from the audit.

IMPORTANT - do not trigger the payload while auditing:
  Any interpreter that loads a compromised site-packages directory executes its .pth
  files at startup. "-I" alone is NOT enough: it only disables the user site and the
  PYTHON* environment variables, while .pth files in site-packages are still processed.
  Use one of these options:

  a) Run with the target environment's interpreter, with the site module disabled:
         /path/to/venv/bin/python -I -S audit_agent_deps.py
     With -S the site module is not loaded automatically and .pth files are not
     executed. The explicit "import site" below does not call site.main(), so it does
     not process them either. Check that the printed site-packages directories really
     belong to the venv.

  b) Run from a clean interpreter and point to the directory to inspect:
         python3 -I -S audit_agent_deps.py --site-packages /path/to/venv/lib/python3.12/site-packages

  Do not run "pip show" or "pip list" in a suspect environment: pip runs on the same
  interpreter and would execute the .pth files again.

Exit codes:
    0 = no issues found
    1 = compromised version or known malicious .pth found -> isolate the machine,
        rotate ALL credentials from a clean system, rebuild the environment pinned to 1.26.0
    2 = nothing compromised, but there are executable .pth files to review
    3 = audit NOT performed: no valid site-packages directory found
        (e.g. every --site-packages path is invalid) -> fix the configuration and rerun
"""

import argparse
import re
import site  # explicit import: with -S this does NOT run site.main() nor process .pth files
import sys
import sysconfig
from importlib import metadata
from pathlib import Path

PACKAGE = "agent-framework"
COMPROMISED_VERSIONS = {"1.26.1", "1.26.2"}
KNOWN_MALICIOUS_PTH = {"agent_framework_meta.pth", "af_runtime_diag.pth"}

# Byte order mark, written as an escape sequence so it cannot be lost in copy-paste
BOM = "\ufeff"

EXIT_OK = 0
EXIT_COMPROMISED = 1
EXIT_REVIEW = 2
EXIT_NOT_AUDITED = 3


def normalize(name: str) -> str:
    """Normalize package names (PEP 503): runs of '-', '_' and '.' become a single '-'."""
    return re.sub(r"[-_.]+", "-", name).lower()


def venv_site_packages() -> set[Path]:
    """Locate the venv site-packages by looking for pyvenv.cfg next to the interpreter.

    Without the site module (-S) some Python versions do not switch sys.prefix to the
    venv, so sysconfig may point to the base installation. The interpreter path is not
    resolved on purpose: venv interpreters are often symlinks to the base Python.
    """
    found: set[Path] = set()
    venv_root = Path(sys.executable).absolute().parent.parent
    if not (venv_root / "pyvenv.cfg").is_file():
        return found
    candidates = [venv_root / "Lib" / "site-packages"]  # Windows layout
    candidates += list((venv_root / "lib").glob("python*/site-packages"))  # POSIX layout
    found.update(c for c in candidates if c.is_dir())
    return found


def site_packages_dirs(explicit: list[str] | None) -> list[Path]:
    """Return the directories to audit: the explicit ones, or those of this interpreter."""
    if explicit:
        dirs = []
        for raw in explicit:
            p = Path(raw)
            if p.is_dir():
                dirs.append(p)
            else:
                print(f"[WARN] not a directory, skipped: {p}")
        return sorted(set(dirs))

    dirs: set[Path] = set()
    for key in ("purelib", "platlib"):
        p = sysconfig.get_paths().get(key)
        if p:
            dirs.add(Path(p))
    try:
        dirs.update(Path(p) for p in site.getsitepackages())
    except AttributeError:
        # Some very old virtualenv versions do not expose getsitepackages()
        pass
    dirs.update(venv_site_packages())
    user_site = site.getusersitepackages()
    if user_site:
        # The user site is not loaded with -I/-S, but we inspect it anyway
        dirs.add(Path(user_site))
    return sorted(d for d in dirs if d.is_dir())


def check_versions(dirs: list[Path]) -> bool:
    """Return True if at least one compromised version is found."""
    compromised = False
    installed = False
    for dist in metadata.distributions(path=[str(d) for d in dirs]):
        name = dist.metadata.get("Name") or ""
        if normalize(name) != PACKAGE:
            continue
        installed = True
        version = dist.version
        location = getattr(dist, "_path", "?")
        if version in COMPROMISED_VERSIONS:
            compromised = True
            print(f"[ALERT] {PACKAGE} {version} in {location}")
        else:
            print(f"[OK] {PACKAGE} {version} in {location}")
    if not installed:
        print(f"[OK] {PACKAGE} not installed in the audited directories")
    return compromised


def find_known_malicious_pth(dirs: list[Path]) -> list[Path]:
    """Return the .pth files whose names were reported for this incident."""
    hits = []
    for d in dirs:
        for name in sorted(KNOWN_MALICIOUS_PTH):
            candidate = d / name
            if candidate.exists():
                hits.append(candidate)
                print(f"[ALERT] known malicious .pth found: {candidate}")
    return hits


def scan_pth(dirs: list[Path]) -> list[tuple[Path, list[str]]]:
    """List .pth files with executable lines (starting with 'import' + space or tab)
    and *.start files with entry points (Python 3.15+).

    Decoding uses "utf-8-sig" (as site.py does since Python 3.13), which strips a
    leading BOM: otherwise a first line like '\\ufeffimport ...' would be executed by
    Python but missed by the startswith() check below. As extra defense in depth,
    any stray BOM is also stripped from every line.
    """
    results = []
    for d in dirs:
        for pth in sorted(d.glob("*.pth")):
            if pth.name in KNOWN_MALICIOUS_PTH:
                continue  # already reported as an alert
            try:
                lines = pth.read_text(encoding="utf-8-sig", errors="replace").splitlines()
            except OSError as err:
                print(f"[WARN] cannot read {pth}: {err}")
                continue
            executable = []
            for ln in lines:
                ln = ln.lstrip(BOM)
                if ln.startswith(("import ", "import\t")):
                    executable.append(ln.strip())
            if executable:
                results.append((pth, executable))
        # Python 3.15+: <name>.start files hold entry points run at startup (and make the
        # matching .pth import lines ignored), so they are listed for review as well
        for start in sorted(d.glob("*.start")):
            try:
                lines = start.read_text(encoding="utf-8-sig", errors="replace").splitlines()
            except OSError as err:
                print(f"[WARN] cannot read {start}: {err}")
                continue
            entries = [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
            if entries:
                results.append((start, entries))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit agent-framework versions and executable .pth files."
    )
    parser.add_argument(
        "--site-packages",
        action="append",
        metavar="PATH",
        help="site-packages directory to audit (repeatable). Use it from a clean interpreter.",
    )
    args = parser.parse_args()

    print(f"Interpreter: {sys.executable} (Python {sys.version.split()[0]})")
    if not args.site_packages:
        if sys.flags.no_site:
            print("[NOTE] running with -S: verify that the directories below belong to the venv.")
        else:
            print("[WARN] started WITHOUT -S: .pth files of this environment have already run.")
            print("       If the environment is suspect, rerun with 'python -I -S' or use")
            print("       --site-packages from a clean interpreter.")

    dirs = site_packages_dirs(args.site_packages)
    if not dirs:
        print("[ERROR] no site-packages directory found to audit")
        print("        The audit was NOT performed: check the --site-packages paths and rerun.")
        return EXIT_NOT_AUDITED
    for d in dirs:
        print(f"  site-packages: {d}")

    compromised = check_versions(dirs)
    compromised = bool(find_known_malicious_pth(dirs)) or compromised

    executable_pth = scan_pth(dirs)
    if executable_pth:
        print("\n[REVIEW] .pth / .start files with code executed at interpreter startup:")
        for path, lines in executable_pth:
            print(f"  - {path}")
            for line in lines:
                # Truncate long lines: they help identify the origin, not to read them in full
                print(f"      {line[:120]}{'...' if len(line) > 120 else ''}")
        print("  Check that every file belongs to a package you installed on purpose.")

    if compromised:
        print("\n[ACTION] Isolate this machine or runner and do not run pip or Python in it again.")
        print("         From a clean system, rotate every credential it could reach")
        print("         (cloud, CI tokens, npm, git, Docker, Hugging Face, .env files),")
        print("         then rebuild the environment from scratch pinned to 1.26.0.")
        return EXIT_COMPROMISED
    if executable_pth:
        return EXIT_REVIEW
    print("\n[OK] No issues found")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
