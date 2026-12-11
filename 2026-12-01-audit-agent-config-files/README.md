# Your AGENTS.md Is Executable Code

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/il-tuo-agents-md-e-codice-eseguibile/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7533855146062196736/) · [Instagram post](https://www.instagram.com/p/Dg0iz1rm-lo/)

## Audit agent configuration files before opening a repo

A read-only Python script that lists agent instruction and configuration files (AGENTS.md, CLAUDE.md, .claude/, .cursor/, .gemini/, .codex/, .mcp.json, VS Code tasks). It flags hooks, MCP servers (including those in .codex/config.toml), folderOpen tasks, non-standard JSON and suspicious phrases like the ones Bitdefender reported. It also analyzes scripts launched by hooks if they are in the repository, even when they sit outside the agent folders. It flags two kinds of files for manual review: files it does not analyze (files of unknown type or with binary content, and files over 2 MB) and symlinks, which it never follows. Before analysis it resolves the given path to an absolute path, even when the path is '.', so it can tell that hook scripts are inside the repository. Keep the script outside the repo. Run it in isolated mode on a freshly cloned repository before you open the repository with an agent: `python3 -I ~/tools/audit_agent_config.py /path/to/repo` (Python 3.9+; TOML parsing needs 3.11+). The script executes nothing. It exits with 1 only when there are real findings and with 2 if the path is invalid, so you can use it in CI too.

File: [`audit_agent_config.py`](./audit_agent_config.py)

## CODEOWNERS: required review for files that instruct agents

With CODEOWNERS, any change to agent instruction or configuration files needs approval from a designated team, the same way sensitive code already does. The patterns also cover nested folders, such as Cursor rules in subfolders. They also cover the editor files that the audit script analyzes, including .vscode/settings.json, where VS Code can declare MCP servers. Copy the file to .github/CODEOWNERS, replace the placeholder team and enable "Require review from Code Owners" in the branch protection or ruleset for the main branch. To test it, open a PR that modifies AGENTS.md and check that the team is requested as a reviewer.

File: [`CODEOWNERS`](./CODEOWNERS)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
