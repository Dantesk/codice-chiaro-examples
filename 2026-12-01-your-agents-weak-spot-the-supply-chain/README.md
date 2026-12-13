# Your Agents' Weak Spot? The Supply Chain

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/il-punto-debole-dei-tuoi-agenti-la-supply-chain/) · [Instagram post](https://www.instagram.com/p/Dg4pmDYj7Sq/)

## Auditing agent-framework and .pth files in a Python environment

The script looks for agent-framework 1.26.1 or 1.26.2 and for the two .pth files reported in the incident (agent_framework_meta.pth and af_runtime_diag.pth). It then lists any other .pth files that contain executable lines, plus any .start files (entry points that Python 3.15 and later run at startup), so you can review them by hand. It reads these files the same way Python 3.13+ does (utf-8-sig), so a leading BOM can't hide them. Run it with the site module disabled: `python -I -S audit_agent_deps.py`. The -I flag alone isn't enough, because Python still executes the .pth files in site-packages. With -S, check that the directories it prints belong to the venv. You can also run it from a clean interpreter with `--site-packages <path>`. The exit code (0, 1, 2 or 3) lets you use it as a pipeline gate. Exit code 3 means the audit didn't run because no valid site-packages directory was found.

File: [`audit_agent_deps.py`](./audit_agent_deps.py)

## A command-injection-safe MCP backup tool (TypeScript)

This is the right pattern for internal MCP tools that run commands on remote hosts. It validates input with zod, only accepts hosts on an allowlist, never uses a local shell, and quotes values explicitly for the remote shell, because ssh joins its arguments into a single string. The read-only policy is enforced on the server, not in the prompt. To try it, run `npm i zod` and then `DEMO=1 npx tsx secure_backup_tool.ts`. The demo shows that the tool rejects non-conforming input before anything runs.

File: [`secure_backup_tool.ts`](./secure_backup_tool.ts)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
