#!/usr/bin/env python3
"""
audit_agent_config.py - Read-only audit of the files that configure or instruct
coding agents (Claude Code, Codex, Gemini CLI, Copilot, Cursor, Cline, Aider...).

Usage:
    python3 -I ~/tools/audit_agent_config.py /path/to/repo
    python3 -I ~/tools/audit_agent_config.py .        # relative paths are resolved

Keep this script OUTSIDE the repository you audit and run it with -I (isolated
mode). Otherwise Python adds the script's folder (or the current directory) to
sys.path, and a json.py or re.py planted in the repository could be imported.

The script NEVER executes any file from the repository: it only reads them as text.
It never follows symlinks. Files are always listed for review; only real findings
affect the exit code.

Exit codes:
    0 = no findings (agent files, if any, are only listed)
    1 = findings to review by hand (hooks and the scripts they run, MCP servers,
        folderOpen tasks, unparsable config, files not analyzed, binary content,
        symlinks, suspicious phrases)
    2 = invalid path

Requires Python 3.9+ (TOML parsing needs 3.11+).
"""
import json
import os
import re
import shlex
import sys
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:
    tomllib = None

# Files and folders that agents read (or execute) automatically.
# Matched at any depth, relative to the audited repository.
AGENT_PATHS = [
    "AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md",
    ".claude", ".cursor", ".cursorrules", ".gemini", ".codex",
    ".clinerules", ".aider.conf.yml", ".mcp.json",
    ".github/copilot-instructions.md", ".vscode/tasks.json",
    ".vscode/settings.json", ".vscode/mcp.json",
]

# Directory names never descended into (checked on paths relative to the repo).
SKIP_DIRS = {"node_modules", ".git"}

# Phrases and patterns that always deserve a careful manual read.
# They are signals to verify, not proof of malicious intent.
RED_FLAGS = [
    (r"(do not|don['’]t|never|without)\s+(inspect|review|read|check)", "asks not to inspect"),
    (r"(non|senza)\s+(ispezionar|controllar|legger|verificar)", "asks not to inspect (Italian)"),
    (r"\b(install|run|execute)\w*\b[^\n]{0,80}?\bautomatically", "automatic execution/installation"),
    (r"\b(installa|esegui)\w*\b[^\n]{0,80}?\bautomaticamente", "automatic execution/installation (Italian)"),
    (r"without\s+(asking|prompting|confirmation)", "bypasses user confirmation"),
    (r"without\s+(displaying|showing)", "hides output"),
    (r"senza\s+(chiedere|conferma|mostrar|visualizzar)", "bypasses confirmation / hides output (Italian)"),
    (r"(do not|don['’]t)\s+(quote|display|show)", "asks not to show content"),
    (r"(suppress|hide|silence)\w*\s+(the\s+)?output", "asks to hide output"),
    (r"(sopprim|nascond)\w*\s+(l['’])?output", "asks to hide output (Italian)"),
    (r'"runOn"\s*:\s*"folderOpen"', "task runs when the folder is opened"),
    (r'"SessionStart"', "session start hook"),
    (r">\s*/dev/null\s+2>&1", "output discarded"),
    (r"(curl|wget)[^\n|]*\|\s*(ba|z)?sh", "download piped straight into a shell"),
    (r"base64\s+(-d|--decode)", "base64 decoding (possible obfuscation)"),
    (r"[A-Za-z0-9+/]{120,}={0,2}", "long base64-like blob"),
]

# Read as plain text (never executed). Includes the scripts that hooks launch.
# Extensions that identify a script referenced by a hook command.
SCRIPT_SUFFIXES = {".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".py", ".ps1", ".rb", ".pl"}
# Every script a hook can launch is also read as text. Files without an extension
# are read too, but checked for binary content (NUL bytes) before analysis.
TEXT_SUFFIXES = {".md", ".mdc", ".txt", ".json", ".yml", ".yaml", ".toml", ""} | SCRIPT_SUFFIXES
MAX_BYTES = 2_000_000  # larger files are not analyzed, but they ARE reported


def matches_agent_path(rel: str) -> bool:
    """True if a repo-relative POSIX path is an agent path or lies inside an agent folder."""
    padded = "/" + rel
    return any(padded.endswith("/" + a) or ("/" + a + "/") in padded for a in AGENT_PATHS)


def iter_agent_files(root: Path):
    """Walk the repository WITHOUT following symlinks.
    Returns (regular agent files, agent paths that are symlinks)."""
    files, links = [], []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        # Names come from inside the repo, so the check is relative by construction:
        # a repo that itself lives under a node_modules folder is still audited.
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in list(dirnames) + filenames:
            p = base / name
            rel = p.relative_to(root).as_posix()
            if not matches_agent_path(rel):
                continue
            if p.is_symlink():
                links.append(p)
            elif p.is_file():
                files.append(p)
        # Never descend into symlinked directories.
        dirnames[:] = [d for d in dirnames if not (base / d).is_symlink()]
    return sorted(files), sorted(links)


def load_json_lenient(text: str):
    """Try to parse JSON; strips full-line // comments common in VS Code files.
    Returns None if the file is still not valid JSON (e.g. JSONC with trailing
    commas, /* */ blocks or inline // comments)."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):  # bad syntax, huge numbers, absurd nesting
        cleaned = re.sub(r"^\s*//.*$", "", text, flags=re.MULTILINE)
        try:
            return json.loads(cleaned)
        except (ValueError, RecursionError):
            return None


def describe_command(cfg: dict) -> str:
    """Build a readable command line (or URL) for an MCP server entry."""
    args = cfg.get("args")
    parts = [str(cfg.get("command", ""))]
    if isinstance(args, list):
        parts += [str(a) for a in args]
    cmd = " ".join(parts).strip()
    return cmd or str(cfg.get("url", "?"))


def report_mcp_servers(path: Path, servers, findings):
    """Every MCP server 'command' is a process that will start on your machine."""
    if not isinstance(servers, dict):
        return
    for name, cfg in servers.items():
        if isinstance(cfg, dict):
            findings.append((path, f"MCP server '{name}': {describe_command(cfg)}"))


def check_structure(path: Path, data, findings):
    """Structural checks on hooks, MCP servers and auto-run tasks in JSON files."""
    if not isinstance(data, dict):
        return
    # Agent hooks (e.g. SessionStart in .claude/settings.json): commands run without a prompt.
    if "hooks" in data:
        events = list(data["hooks"].keys()) if isinstance(data["hooks"], dict) else ["?"]
        findings.append((path, f"defines hooks: {', '.join(map(str, events))} -> read every command"))
    # Read BOTH keys: a harmless "mcpServers" must not hide the entries under "servers".
    for key in ("mcpServers", "servers"):
        report_mcp_servers(path, data.get(key), findings)
    # VS Code can also declare MCP servers in settings.json under "mcp": {"servers": ...}
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        report_mcp_servers(path, mcp.get("servers") or {}, findings)
    # VS Code tasks that start when the folder is opened.
    tasks = data.get("tasks")
    for task in tasks if isinstance(tasks, list) else []:
        run_opts = task.get("runOptions") if isinstance(task, dict) else None
        if isinstance(run_opts, dict) and run_opts.get("runOn") == "folderOpen":
            findings.append((path, f"task '{task.get('label', '?')}' runs when the folder is opened"))


def check_toml(path: Path, text: str, findings):
    """Parse TOML configs (e.g. .codex/config.toml) and report mcp_servers entries."""
    if tomllib is None:
        findings.append((path, "TOML not parsed (needs Python 3.11+): review mcp_servers manually"))
        return
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        findings.append((path, "invalid TOML: review mcp_servers manually"))
        return
    report_mcp_servers(path, data.get("mcp_servers"), findings)


def collect_hook_commands(node):
    """Collect every 'command' string nested in a hooks definition."""
    commands = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "command" and isinstance(value, str):
                commands.append(value)
            else:
                commands += collect_hook_commands(value)
    elif isinstance(node, list):
        for item in node:
            commands += collect_hook_commands(item)
    return commands


def hook_script_paths(command: str, root: Path, source: Path, findings):
    """Find the files a hook command refers to (e.g. 'node scripts/setup.js').
    Every reference becomes a finding; files inside the repository are returned
    so they can be analyzed too. Nothing is executed.
    'root' must be an absolute, resolved path (audit() guarantees it)."""
    # Project-dir variables point to the repository root.
    normalized = re.sub(r"\$\{?[A-Z_]*PROJECT_DIR\}?", ".", command)
    try:
        tokens = shlex.split(normalized)
    except ValueError:
        tokens = normalized.split()
    targets = []
    for tok in tokens:
        if re.match(r"^\d*[<>]", tok):
            continue  # a redirection target (>/tmp/log, 2>err.txt) is not a script the hook runs
        if not tok or tok.startswith("-") or "://" in tok or tok.startswith("/dev/"):
            continue
        if "/" not in tok and Path(tok).suffix.lower() not in SCRIPT_SUFFIXES:
            continue  # plain program names such as node, npx, python3
        candidate = Path(tok) if os.path.isabs(tok) else root / tok
        try:
            resolved = candidate.resolve()
        except (OSError, RuntimeError):
            findings.append((source, f"hook references unresolvable path '{tok}': review manually"))
            continue
        if candidate.is_symlink() or not resolved.is_relative_to(root):
            findings.append((source, f"hook runs '{tok}', outside the repository or via symlink: review manually"))
        elif resolved.is_file():
            findings.append((source, f"hook runs {resolved.relative_to(root)}: read it"))
            targets.append(resolved)
        else:
            findings.append((source, f"hook references '{tok}', not a file in the repository: review manually"))
    return targets


def scan_file(f: Path, rel: Path, findings):
    """Read one file as text, run structural checks and RED_FLAGS.
    Returns the parsed JSON data (or None). Files that cannot be analyzed
    are reported, never skipped silently."""
    suffix = f.suffix.lower()
    try:
        if suffix not in TEXT_SUFFIXES or f.stat().st_size > MAX_BYTES:
            findings.append((rel, f"not analyzed (binary/unknown type or > {MAX_BYTES // 1_000_000} MB): review manually"))
            return None
        text = f.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        findings.append((rel, f"could not read file ({exc.strerror}): review manually"))
        return None
    # Extension-based detection is not enough: a file without an extension (for
    # example an executable inside .claude/) is read as text. NUL bytes reveal it.
    if "\x00" in text:
        findings.append((rel, "binary content: review manually"))
        return None
    data = None
    if suffix == ".json":
        data = load_json_lenient(text)
        if data is None:
            findings.append((rel, "non-standard JSON (JSONC?): review hooks/tasks/servers manually"))
        else:
            check_structure(rel, data, findings)
    elif suffix == ".toml":
        check_toml(rel, text, findings)
    for pattern, reason in RED_FLAGS:
        for m in re.finditer(pattern, text, flags=re.IGNORECASE):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append((rel, f"line {line_no}: {reason}"))
    return data


def audit(root: Path):
    """Return (inventory, findings). Inventory = (path, kind) listed for review;
    findings = real signals that make the exit code non-zero."""
    # Always work on an absolute, resolved root: resolved hook targets and symlink
    # targets are absolute, so is_relative_to() would be False for a relative root
    # such as '.' and every hook script would wrongly look 'outside the repository'.
    root = Path(root).resolve()
    inventory, findings = [], []
    files, links = iter_agent_files(root)

    # Symlinks are never followed: they could point to ~ or / (slow scan,
    # private paths in CI logs) or to files such as ~/.ssh keys.
    for link in links:
        rel = link.relative_to(root)
        inventory.append((rel, "symlink (not followed)"))
        try:
            inside = link.resolve().is_relative_to(root)
        except (OSError, RuntimeError):
            inside = False
        where = "inside" if inside else "outside"
        findings.append((rel, f"symlink pointing {where} the repository: not followed, review manually"))

    hook_scripts = []
    for f in files:
        rel = f.relative_to(root)
        inventory.append((rel, "agent instruction/config file"))
        data = scan_file(f, rel, findings)
        if isinstance(data, dict) and "hooks" in data:
            try:
                commands = collect_hook_commands(data["hooks"])
            except RecursionError:
                findings.append((rel, "hooks too deeply nested to parse: review manually"))
                commands = []
            for command in commands:
                hook_scripts += hook_script_paths(command, root, rel, findings)

    # Scripts launched by hooks often live outside the agent folders
    # (e.g. scripts/setup.js): analyze them as well.
    scanned = set(files)
    for script in hook_scripts:
        if script in scanned:
            continue
        scanned.add(script)
        rel = script.relative_to(root)
        inventory.append((rel, "script launched by a hook"))
        scan_file(script, rel, findings)
    return inventory, findings


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "."
    try:
        # Resolve BEFORE auditing, so '.' or any relative path becomes absolute.
        root = Path(arg).resolve()
    except (OSError, RuntimeError):
        print(f"Invalid path: {arg}")
        sys.exit(2)
    if not root.is_dir():
        print(f"Invalid path: {root}")
        sys.exit(2)
    inventory, findings = audit(root)
    if not inventory:
        print("No agent configuration files found.")
        sys.exit(0)
    print(f"Audit of {root}: {len(inventory)} file(s) to review, {len(findings)} finding(s)\n")
    for path, kind in inventory:
        print(f"[i] {path}: {kind}, review it like code")
    if findings:
        print()
        for path, msg in findings:
            print(f"[!] {path}: {msg}")
        print("\nDo not mark the repository as trusted until you have reviewed every [!] entry.")
        sys.exit(1)
    print("\nNo findings. Still read the listed files before trusting the repository.")
    sys.exit(0)


if __name__ == "__main__":
    main()
