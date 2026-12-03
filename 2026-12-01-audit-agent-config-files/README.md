# Your AGENTS.md Is Executable Code

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/il-tuo-agents-md-e-codice-eseguibile/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7533855146062196736/)

## Audit agent configuration files before opening a repo

A read-only Python script that lists agent instruction and configuration files (AGENTS.md, CLAUDE.md, .claude/, .cursor/, .gemini/, .mcp.json, VS Code tasks) and flags hooks, MCP servers, auto-run tasks and suspicious phrases. Run it on a freshly cloned repository before you open it with an agent: `python3 -I audit_agent_config.py /path/to/repo`. It never executes anything. It exits with code 1 when it finds items to review, so you can also use it in CI.

File: [`audit_agent_config.py`](./audit_agent_config.py)

## CODEOWNERS: mandatory review for the files that instruct agents

With CODEOWNERS, every change to agent instruction and configuration files requires approval from a designated group, just as it already does for sensitive code. Copy it to .github/CODEOWNERS, replace the placeholder team and enable "Require review from Code Owners" in the branch protection or ruleset for your main branch. To try it, open a PR that modifies AGENTS.md and check that the team is requested as a reviewer.

File: [`CODEOWNERS`](./CODEOWNERS)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
