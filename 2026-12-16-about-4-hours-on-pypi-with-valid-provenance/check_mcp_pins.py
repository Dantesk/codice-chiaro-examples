#!/usr/bin/env python3
"""
check_mcp_pins.py - Read-only audit of MCP client configuration files.

Flags MCP servers that are launched without a pinned version (uvx, npx,
pipx, docker/podman), servers pinned to publicly reported malicious
versions, and env/header/arg entries that look like plaintext secrets.

It never executes any MCP server and never prints secret values.

Usage:
    python3 check_mcp_pins.py                    # scan default locations
    python3 check_mcp_pins.py --project .        # also scan ./.vscode and ./.cursor
    python3 check_mcp_pins.py --no-defaults --project .    # project files only (CI)
    python3 check_mcp_pins.py --config path/to/mcp.json --json

Exit codes: 0 = no HIGH findings, 1 = at least one HIGH finding,
2 = invalid arguments (including a --config file that does not exist).
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

# Versions publicly reported as malicious. Extend this list as advisories appear.
# zotero-mcp-server 0.18.1: GHSA-997x-r2vh-w8r5 / MAL-2026-21771.
# 0.18.2 never reached PyPI but existed as a GitHub tag and GHCR images.
KNOWN_BAD_PACKAGES = {
    "zotero-mcp-server": {"0.18.1", "0.18.2"},
}
KNOWN_BAD_IMAGES = {
    "ghcr.io/54yyyu/zotero-mcp": {
        "0.18", "0.18-all", "0.18-core",
        "0.18.1", "0.18.1-all", "0.18.1-core",
        "0.18.2", "0.18.2-all", "0.18.2-core",
    },
}
# Digests of those builds, including the ones "latest" and "main" pointed to on
# 10 December 2026 (StepSecurity and SafeDep reports): a digest pin can be bad too.
KNOWN_BAD_DIGESTS = {
    "sha256:092c404da6c19901dcbd38b0f65d9f9f74268339555d875edb27b89e0d3e7954",
    "sha256:7b9ea0aa53dba6f2f278e91a4eff724814399f3f92ea6d27aa2c84d9b7faf659",
    "sha256:acd96eea20faaf6082aa1395fba400dd3ffcf447483e55e971469deac1e6f5b5",
    "sha256:aeb9a9dffb6d72a43cd1f21cb5bac37b319a9db2505c9111b4904f2862aeb9ed",
    "sha256:c1f87925bdd6a38f5c3fdb7bec35e805a0908f196b5bb7b971d5af44ed7a9edc",
    "sha256:cc53f163845b888694bad1d7bcd002c777a303df2b15dba55571872b822c0288",
    "sha256:ebaa4a2e0fad4f203265867743f8a943b81c22568c3b290909f9d6cf73ae2676",
}
MUTABLE_TAGS = {"latest", "main", "master", "edge", "nightly"}

SECRET_NAME_RE = re.compile(
    r"(api[_-]?key|token|secret|passw(or)?d|credential|private[_-]?key|auth)",
    re.IGNORECASE,
)
SECRET_FLAG_RE = re.compile(
    r"^--?[\w-]*(key|token|secret|password)[\w-]*$", re.IGNORECASE
)
# No "*" in the version: ==0.18.* is a prefix match, not an exact pin.
PY_EXACT_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^,;\s*]+)$"
)
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")

# Options followed by a value, from "uvx --help": keep the list aligned with your uv.
UVX_VALUE_OPTS = {
    "--from", "--with", "-w", "--with-editable", "--with-requirements",
    "--python", "-p", "--python-platform", "--python-preference", "--torch-backend",
    "--index", "--default-index", "--index-url", "-i", "--extra-index-url",
    "--find-links", "-f", "--index-strategy", "--keyring-provider",
    "--constraints", "--constraint", "-c", "--overrides", "--override",
    "--build-constraints", "--build-constraint", "-b",
    "--upgrade-package", "-P", "--upgrade-group", "--resolution",
    "--prerelease", "--prerelease-package", "--fork-strategy",
    "--exclude-newer", "--exclude-newer-package", "--no-sources-package",
    "--reinstall-package", "--refresh-package", "--link-mode",
    "--config-setting", "--config-settings", "-C", "--config-settings-package",
    "--no-build-isolation-package", "--no-build-package", "--no-binary-package",
    "--env-file", "--directory", "--project", "--config-file", "--cache-dir",
    "--color", "--allow-insecure-host",
}
NPX_VALUE_OPTS = {
    "-p", "--package", "--registry", "--cache", "-c", "--call",
    "-w", "--workspace", "--prefix", "--userconfig", "--loglevel",
}
PIPX_VALUE_OPTS = {"--spec", "--with", "--python", "--index-url", "-i", "--pip-args"}
DOCKER_VALUE_OPTS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name",
    "--network", "--net", "-p", "--publish", "-w", "--workdir", "-u",
    "--user", "--entrypoint", "--platform", "--cpus", "-m", "--memory",
    "-l", "--label", "--add-host", "--cap-add", "--cap-drop",
    "--security-opt", "--pull", "--hostname", "-h", "--dns", "--tmpfs",
    "--ulimit", "--device", "--log-driver", "--log-opt", "--restart",
}


@dataclass
class Finding:
    level: str  # HIGH, MEDIUM, INFO
    config: str
    server: str
    message: str


def user_config_paths() -> list[Path]:
    home = Path.home()
    paths: list[Path] = []
    system = platform.system()
    if system == "Darwin":
        paths.append(home / "Library/Application Support/Claude/claude_desktop_config.json")
    elif system == "Windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            paths.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
    else:
        paths.append(home / ".config/Claude/claude_desktop_config.json")
    paths.append(home / ".cursor" / "mcp.json")
    return paths


def project_config_paths(project: Path) -> list[Path]:
    return [project / ".cursor" / "mcp.json", project / ".vscode" / "mcp.json"]


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments outside of strings, then trailing commas."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_servers(path: Path) -> list[tuple[str, dict]]:
    text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = json.loads(strip_jsonc(text))  # VS Code mcp.json allows comments
    if not isinstance(data, dict):
        return []
    # Claude Desktop and Cursor use "mcpServers"; VS Code uses "servers". Read both, as a
    # list of pairs: the same name under the two keys must not hide one of the entries.
    groups = [data.get(key) for key in ("mcpServers", "servers")]
    return [item for group in groups if isinstance(group, dict) for item in group.items()]


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def option_value(args: list[str], names: list[str]) -> Optional[str]:
    """Value of the first matching option, as '--from x' or '--from=x'."""
    for i, a in enumerate(args):
        for name in names:
            if a == name and i + 1 < len(args):
                return args[i + 1]
            if a.startswith(name + "="):
                return a.split("=", 1)[1]
    return None


def split_args(args: list[str], value_opts: set[str]) -> tuple[list[str], Optional[str]]:
    """Return (options of the launcher, first positional argument or None).

    What follows the first positional belongs to the server: its own -p or
    --from must not be read as an option of npx or uvx.
    """
    skip = False
    for i, a in enumerate(args):
        if skip:
            skip = False
        elif a.startswith("-"):
            skip = a in value_opts
        else:
            return args[:i], a
    return args, None


def package_spec(args: list[str], names: list[str], value_opts: set[str]) -> Optional[str]:
    """Package given with an option such as --from, otherwise the first positional."""
    own, positional = split_args(args, value_opts)
    return option_value(own, names) or positional


def parse_python_spec(spec: str) -> tuple[str, Optional[str]]:
    """Return (normalized name, exact version or None)."""
    spec = spec.strip()
    if "://" in spec or spec.startswith("git+"):
        return spec, None
    m = PY_EXACT_RE.match(spec)
    if m:
        return normalize(m.group(1)), m.group(3)
    if "@" in spec:
        name, _, ver = spec.partition("@")
        name = re.sub(r"\[.*\]$", "", name)
        if ver and ver != "latest" and "*" not in ver:
            return normalize(name), ver
        return normalize(name), None
    return normalize(re.split(r"[<>=!~\[;\s]", spec, maxsplit=1)[0]), None


def check_python_runner(tool: str, spec: Optional[str], cfg: str, srv: str) -> list[Finding]:
    if not spec:
        return [Finding("INFO", cfg, srv, f"{tool}: could not determine the package spec")]
    name, ver = parse_python_spec(spec)
    if ver is None:
        when = (
            "on every launch" if spec.endswith("@latest")
            else "on first run and whenever the cache is cleaned or refreshed"
        )
        return [Finding(
            "HIGH", cfg, srv,
            f"{tool} resolves '{spec}' without an exact version: the newest upload "
            f"is picked {when}. Pin it, e.g. --from '{name}==<version>'.",
        )]
    if ver in KNOWN_BAD_PACKAGES.get(name, set()):
        return [Finding("HIGH", cfg, srv, f"{name}=={ver} is a publicly reported malicious version")]
    return [Finding("INFO", cfg, srv, f"{tool}: {name} pinned to {ver}")]


def check_npx(args: list[str], cfg: str, srv: str) -> list[Finding]:
    spec = package_spec(args, ["-p", "--package"], NPX_VALUE_OPTS)
    if not spec:
        return [Finding("INFO", cfg, srv, "npx: could not determine the package spec")]
    at = spec.rfind("@")
    name, ver = (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")
    if not SEMVER_RE.match(ver):
        return [Finding(
            "HIGH", cfg, srv,
            f"npx runs '{spec}' without an exact version: pin it as {name}@<x.y.z>",
        )]
    return [Finding("INFO", cfg, srv, f"npx: {name} pinned to {ver}")]


def check_container(args: list[str], cfg: str, srv: str) -> list[Finding]:
    if "run" not in args:
        return [Finding("INFO", cfg, srv, "container command without 'run': review manually")]
    _, image = split_args(args[args.index("run") + 1:], DOCKER_VALUE_OPTS)
    if not image:
        return [Finding("INFO", cfg, srv, "container: could not determine the image")]
    ref, _, digest = image.partition("@")
    last = ref.rsplit("/", 1)[-1]
    repo, tag = (ref.rsplit(":", 1) if ":" in last else (ref, "latest"))
    # Known bad first: a digest identifies the content, it does not make it safe.
    if digest in KNOWN_BAD_DIGESTS or tag in KNOWN_BAD_IMAGES.get(repo, set()):
        return [Finding("HIGH", cfg, srv, f"{image} is a publicly reported malicious image")]
    if digest.startswith("sha256:"):
        return [Finding("INFO", cfg, srv, f"image pinned by digest: {image}")]
    if tag.split("-", 1)[0] in MUTABLE_TAGS:  # also variants such as latest-core
        return [Finding("HIGH", cfg, srv, f"image '{image}' uses the mutable tag '{tag}': pin by digest")]
    return [Finding("MEDIUM", cfg, srv, f"image '{image}' is pinned by tag only; tags are mutable, pin by digest")]


def check_secrets(server: dict, cfg: str, srv: str) -> list[Finding]:
    findings: list[Finding] = []
    for section in ("env", "headers"):
        values = server.get(section) or {}
        if not isinstance(values, dict):
            continue
        for key, val in values.items():
            if not isinstance(val, str) or not val.strip():
                continue
            if val.startswith("${"):  # reference to an input or env var, not a literal
                continue
            if SECRET_NAME_RE.search(key) or (section == "headers" and key.lower() == "authorization"):
                findings.append(Finding(
                    "MEDIUM", cfg, srv,
                    f"{section} '{key}' looks like a plaintext secret (value not shown); "
                    "use an OS keychain, a secret manager or VS Code inputs with password: true",
                ))
    args = server.get("args") or []
    for i, a in enumerate(args):
        if not isinstance(a, str):
            continue
        flag = a.split("=", 1)[0]
        has_inline = "=" in a and not a.split("=", 1)[1].startswith("${")
        has_next = i + 1 < len(args) and not str(args[i + 1]).startswith(("-", "${"))
        if SECRET_FLAG_RE.match(flag) and (has_inline or has_next):
            findings.append(Finding(
                "MEDIUM", cfg, srv,
                f"argument '{flag}' appears to carry a plaintext secret (value not shown)",
            ))
    return findings


def analyze_server(name: str, server: dict, cfg: str) -> list[Finding]:
    if not isinstance(server, dict):
        return [Finding("INFO", cfg, name, "unexpected server entry format")]
    if server.get("disabled") is True:
        return [Finding("INFO", cfg, name, "server is disabled")]
    findings = check_secrets(server, cfg, name)
    if server.get("url") or server.get("type") in ("http", "sse", "streamable-http"):
        findings.append(Finding("INFO", cfg, name, "remote server: review the URL, its owner and auth headers"))
        return findings
    command = str(server.get("command") or "")
    args = [str(a) for a in (server.get("args") or [])]
    base = re.sub(r"\.(exe|cmd|bat)$", "", Path(command).name.lower())

    if base == "uvx":
        spec = package_spec(args, ["--from"], UVX_VALUE_OPTS)
        findings += check_python_runner("uvx", spec, cfg, name)
    elif base == "uv" and args[:2] == ["tool", "run"]:
        spec = package_spec(args[2:], ["--from"], UVX_VALUE_OPTS)
        findings += check_python_runner("uv tool run", spec, cfg, name)
    elif base == "pipx" and args[:1] == ["run"]:
        spec = package_spec(args[1:], ["--spec"], PIPX_VALUE_OPTS)
        findings += check_python_runner("pipx run", spec, cfg, name)
    elif base in ("npx", "bunx"):
        findings += check_npx(args, cfg, name)
    elif base in ("docker", "podman"):
        findings += check_container(args, cfg, name)
    else:
        findings.append(Finding(
            "INFO", cfg, name,
            f"launched via '{command or '?'}': the version depends on how it was installed; "
            "verify it from package metadata (pip show / npm ls), never by running the tool",
        ))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only audit of MCP client configs.")
    parser.add_argument("--project", type=Path, help="project dir to scan for .vscode/.cursor mcp.json")
    parser.add_argument("--config", type=Path, action="append", default=[], help="extra config file")
    parser.add_argument("--no-defaults", action="store_true", help="skip user-level locations")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    opts = parser.parse_args()

    for path in opts.config:
        if not path.expanduser().is_file():  # a typo must not look like a clean scan
            parser.error(f"config file not found: {path}")
    candidates = [] if opts.no_defaults else user_config_paths()
    if opts.project is not None:
        candidates += project_config_paths(opts.project)
    candidates += opts.config
    seen: set[Path] = set()
    findings: list[Finding] = []
    scanned: list[str] = []

    for path in candidates:
        path = path.expanduser().resolve()
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        scanned.append(str(path))
        try:
            servers = load_servers(path)
        except (OSError, ValueError) as exc:  # invalid JSON or not UTF-8
            findings.append(Finding("INFO", str(path), "-", f"could not parse file: {exc}"))
            continue
        if not servers:
            findings.append(Finding("INFO", str(path), "-", "no MCP servers defined"))
        for name, server in servers:
            findings += analyze_server(name, server, str(path))

    order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    findings.sort(key=lambda f: (order.get(f.level, 3), f.config, f.server))
    high = sum(f.level == "HIGH" for f in findings)
    medium = sum(f.level == "MEDIUM" for f in findings)

    if opts.json:
        print(json.dumps({"scanned": scanned, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        if not scanned:
            print("No MCP config files found. Use --config or --project.")
        for path in scanned:
            print(f"Scanned: {path}")
        print()
        for f in findings:
            print(f"[{f.level:<6}] {Path(f.config).name} :: {f.server} -> {f.message}")
        print(f"\nSummary: {high} HIGH, {medium} MEDIUM, {len(findings) - high - medium} INFO")
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())
