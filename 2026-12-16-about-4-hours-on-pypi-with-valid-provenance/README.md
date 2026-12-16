# About 4 hours on PyPI, with valid provenance

Track: **AI & security** · 2026-12-16 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/quasi-4-ore-su-pypi-con-provenance-valida/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7539024439418703872/) · [Instagram post](https://www.instagram.com/p/DhBLSVXFDZV/)

## Audit MCP configurations: unpinned servers and plaintext secrets

A read-only Python script that scans claude_desktop_config.json, ~/.cursor/mcp.json and .vscode/mcp.json. It reports servers launched with uvx, npx, pipx or docker without an exact version or digest, publicly reported malicious versions (e.g. zotero-mcp-server 0.18.1), and env vars, headers or arguments that look like plaintext secrets, without ever printing secret values or running any server. To try it, run `python3 check_mcp_pins.py --project .`, adding `--json` for CI output. It exits with code 1 if it finds any HIGH issues.

File: [`check_mcp_pins.py`](./check_mcp_pins.py)

## A 7-day cooldown for uvx and uv with exclude-newer

A user-level uv configuration that excludes packages uploaded less than 7 days ago; it requires uv 0.9.17 or later. uv tool commands (uvx, uv tool run) ignore project configuration and read only user- and system-level files, so this is where the setting belongs for MCP servers launched via uvx. To try it, put a package with a recent release in a requirements.in and compare `uv pip compile requirements.in` with `uv pip compile --no-config requirements.in`. With the cooldown active, an earlier version is resolved.

File: [`uv.toml`](./uv.toml)

## PyPI release workflow with human approval and tag checks

An example release.yml for anyone who publishes an MCP server, or any Python package, with Trusted Publishing. Before publishing, it stops the release if the tagged commit is not on main, has no verified signature, or adds new binary files; the publish job then runs in a 'pypi' environment that you must set up with required reviewers and 'Prevent self-review'. To try it, replace YOUR_PACKAGE_NAME, and for a dry run add `repository-url: https://test.pypi.org/legacy/` to the publish step and push a test tag in a test repository registered as a Trusted Publisher on TestPyPI.

File: [`release.yml`](./release.yml)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
