# Nearly 4 hours online with valid provenance: what to change

Track: **AI & security** · 2026-12-16 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/quasi-4-ore-su-pypi-con-provenance-valida/) · [Instagram post](https://www.instagram.com/p/DhBLSVXFDZV/)

## Auditing MCP configurations: unpinned servers and plaintext secrets

A read-only Python script that scans claude_desktop_config.json, ~/.cursor/mcp.json and (with --project) .vscode/mcp.json and .cursor/mcp.json. It flags servers launched with uvx, npx, pipx or docker without an exact version or digest, versions known to be malicious (e.g. zotero-mcp-server 0.18.1), and env, header or argument values that look like plaintext secrets. It never prints secret values and never runs any server. To try it, run `python3 check_mcp_pins.py --project .` (add `--json` for CI output); it exits with code 1 if it finds any HIGH issues.

File: [`check_mcp_pins.py`](./check_mcp_pins.py)

## A 7-day cooldown for uvx and uv with exclude-newer

A user-level uv configuration that excludes packages uploaded less than 7 days ago. For `tool` commands (uvx, uv tool run, uv tool install), uv ignores project configuration and reads only user-level and system-level files, so a cooldown for MCP servers launched via uvx has to go there. Requires uv ≥ 0.9.17. To try it, list a package with a recent release in a requirements.in and compare `uv pip compile requirements.in` with `uv pip compile --no-config requirements.in`: with the cooldown active, uv resolves an earlier version.

File: [`uv.toml`](./uv.toml)

## PyPI release workflow with human approval and tag checks

An example release.yml for publishing an MCP server (or any Python package) with Trusted Publishing. Before anything is published, it stops the release if the tagged commit is not on main, has no verified signature, or adds new binary files since the previous tag. The publish job runs in a 'pypi' environment, which you must configure with required reviewers and 'Prevent self-review'. To try it, replace YOUR_PACKAGE_NAME, set `repository-url: https://test.pypi.org/legacy/` on the publish step, register the Trusted Publisher on TestPyPI, and push a test tag to a throwaway repository.

File: [`release.yml`](./release.yml)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
