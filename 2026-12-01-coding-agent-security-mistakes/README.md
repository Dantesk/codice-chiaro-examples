# 5 Mistakes That Make Your Coding Agent Hackable

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/5-errori-che-rendono-hackerabile-il-tuo-coding-agent/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7534881966832406529/)

## Local audit of an AI coding agent setup (5 checks)

Read-only bash script that checks the 5 points from the post: services listening on all interfaces, readable .env files in the project, tokens in shell history (it shows only the file and line number, never the value), minimum versions of Claude Code and Codex, and whether it runs inside a container. Run it from the project root with `bash audit_agent_setup.sh .` and review the [WARNING] lines.

File: [`audit_agent_setup.sh`](./audit_agent_setup.sh)

## Claude Code project settings: explicit confirmations and excluded secrets

Example .claude/settings.json that pins the confirmation-based mode (so the session doesn't start in auto mode by default), denies read access to .env files and secret folders, and requires confirmation for network commands. Remove the comments before saving it as settings.json and check the keys against the documentation for your version; then run /status to see whether any rule is being ignored.

File: [`claude-settings.example.jsonc`](./claude-settings.example.jsonc)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
