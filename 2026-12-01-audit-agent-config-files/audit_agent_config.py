#!/usr/bin/env python3
"""
audit_agent_config.py - Read-only audit of the files that configure or instruct
coding agents (Claude Code, Codex, Gemini CLI, Copilot, Cursor, Cline, Aider...).

Usage:
    python3 -I audit_agent_config.py /path/to/repo

The script does NOT execute any file in the repository: it only reads them as text.
Exit code: 0 = nothing to report, 1 = items to review manually.
"""
import json
import re
import sys
from pathlib import Path

# Files and folders that agents read (or execute) automatically.
AGENT_PATHS = [
    "AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md",
    ".claude", ".cursor", ".cursorrules", ".gemini", ".codex",
    ".clinerules", ".aider.conf.yml", ".mcp.json",
    ".github/copilot-instructions.md", ".vscode/tasks.json",
    ".vscode/settings.json", ".vscode/mcp.json",
]

# Phrases that always deserve a careful read when they appear in an instruction file.
# They are signals to verify, not proof of malicious intent.
# (The Italian-language patterns are intentional: they match Italian instruction files.)
RED_FLAGS = [
    (r"(do not|don't|never|without)\s+(inspect|review|read|check)", "asks not to inspect"),
    (r"(non|senza)\s+(ispezionar|controllar|legger|verificar)", "asks not to inspect"),
    (r"(install|run|execute)\w*\s+(it\s+)?automatically", "automatic execution/installation"),
    (r"(installa|esegui)\w*\s+automaticamente", "automatic execution/installation"),
    (r"(suppress|hide|silence)\w*\s+(the\s+)?output", "asks to hide the output"),
    (r"(sopprim|nascond)\w*\s+(l')?output", "asks to hide the output"),
    (r">\s*/dev/null\s+2>&1", "output discarded"),
    (r"(curl|wget)[^\n|]*\|\s*(ba|z)?sh", "download piped straight into the shell"),
    (r"base64\s+(-d|--decode)", "base64 decoding (possible obfuscation)"),
    (r"[A-Za-z0-9+/]{120,}={0,2}", "long base64-like blob"),
]

TEXT_SUFFIXES = {".md", ".mdc", ".txt", ".json", ".yml", ".yaml", ".toml", ""}
MAX_BYTES = 2_000_000  # avoid reading huge files


def iter_agent_files(root: Path):
    """Return the agent configuration files present in the repo (including nested ones)."""
    found = set()
    for rel in AGENT_PATHS:
        for p in root.rglob(Path(rel).name):
            if "node_modules" in p.parts or ".git" in p.parts:
                continue
            if not p.as_posix().endswith(rel):
                continue
            if p.is_dir():
                found.update(f for f in p.rglob("*") if f.is_file())
            elif p.is_file():
                found.add(p)
    return sorted(found)


def load_json_lenient(text: str):
    """Try to parse JSON, stripping the // comments typical of VS Code files."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):  # bad syntax, huge numbers, absurd nesting
        cleaned = re.sub(r"^\s*//.*$", "", text, flags=re.MULTILINE)
        try:
            return json.loads(cleaned)
        except (ValueError, RecursionError):
            return None


def check_structure(path: Path, data, findings):
    """Structural checks on hooks, MCP servers and auto-run tasks."""
    if not isinstance(data, dict):
        return
    # Agent hooks (e.g. SessionStart in .claude/settings.json): commands run without a prompt.
    if "hooks" in data:
        events = list(data["hooks"].keys()) if isinstance(data["hooks"], dict) else ["?"]
        findings.append((path, f"defines hooks: {', '.join(events)} -> read every command"))
    # MCP servers: every 'command' is a process that will be started on your machine.
    servers = data.get("mcpServers") or data.get("servers") or {}
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if isinstance(cfg, dict):
                cmd = " ".join([str(cfg.get("command", ""))] + [str(a) for a in (cfg.get("args") if isinstance(cfg.get("args"), list) else [])])
                findings.append((path, f"MCP server '{name}': {cmd.strip() or cfg.get('url', '?')}"))
    # VS Code tasks that start when the folder is opened.
    for task in data.get("tasks", []) if isinstance(data.get("tasks"), list) else []:
        run_opts = task.get("runOptions") if isinstance(task, dict) else None
        if isinstance(run_opts, dict) and run_opts.get("runOn") == "folderOpen":
            findings.append((path, f"task '{task.get('label', '?')}' runs when the folder is opened"))


def audit(root: Path):
    findings = []
    files = iter_agent_files(root)
    for f in files:
        rel = f.relative_to(root)
        findings.append((rel, "agent configuration/instruction file: review it as code"))
        if f.suffix.lower() not in TEXT_SUFFIXES or f.stat().st_size > MAX_BYTES:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        if f.suffix.lower() == ".json":
            check_structure(rel, load_json_lenient(text), findings)
        for pattern, reason in RED_FLAGS:
            for m in re.finditer(pattern, text, flags=re.IGNORECASE):
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append((rel, f"line {line_no}: {reason}"))
    return files, findings


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    if not root.is_dir():
        print(f"Invalid path: {root}")
        sys.exit(2)
    files, findings = audit(root)
    if not files:
        print("No agent configuration files found.")
        sys.exit(0)
    print(f"Audit of {root}: {len(files)} agent files, {len(findings)} findings\n")
    for path, msg in findings:
        print(f"[!] {path}: {msg}")
    print("\nDo not mark the repository as trusted until you have read every item above.")
    sys.exit(1)


if __name__ == "__main__":
    main()
