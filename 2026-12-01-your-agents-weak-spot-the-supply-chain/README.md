# Your Agents' Weak Spot? The Supply Chain

Track: **AI & security** · 2026-12-01

## Auditing agent-framework and .pth files in a Python environment

The script checks for agent-framework 1.26.1 or 1.26.2 and for the two .pth files reported in the incident (agent_framework_meta.pth, af_runtime_diag.pth). It then lists any other .pth files with executable lines and any .start files (entry points that Python 3.15+ runs at startup) for manual review, decoding them as utf-8-sig like Python 3.13+ does, so a leading BOM cannot hide an executable first line. Run it with the target environment's interpreter and the site module disabled (`python -I -S audit_agent_deps.py`, then check that the printed directories belong to the venv): -I alone is not enough, because Python would still execute the .pth files in site-packages. Alternatively, run it from a clean interpreter with `--site-packages <path>`. Exit codes 0/1/2/3 make it usable as a pipeline gate, and 3 means the audit did not run because no valid site-packages directory was found.

File: [`audit_agent_deps.py`](./audit_agent_deps.py)

## Backup MCP tool without command injection (TypeScript)

A safe pattern for internal MCP tools that run commands on remote hosts: zod input validation, a host allowlist, no local shell, and explicit quoting for the remote shell, because ssh joins its arguments into a single command string. The read-only policy is enforced in the server code, not left to the prompt. To try it, run `npm i zod` and then `DEMO=1 npx tsx secure_backup_tool.ts`; the demo shows that invalid input is rejected before anything runs.

File: [`secure_backup_tool.ts`](./secure_backup_tool.ts)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
