# 5 mistakes that make your coding agent hackable

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/5-errori-che-rendono-hackerabile-il-tuo-coding-agent/) · [Instagram post](https://www.instagram.com/p/Dg9q1fHDefm/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7534881966832406529/)

## Local audit of an AI coding agent setup (5 checks)

Read-only bash script that runs the five checks from the post: services listening on all interfaces (if ss fails, the check is skipped and never reported as a false [OK]), readable .env files and private keys (.pub files excluded) plus Read(...) deny rules in every Claude Code settings file, tokens in shell history including inline JSON such as "Authorization":"Bearer …" (only the file and line numbers are printed, never the value), minimum versions with the permissions.defaultMode declared in local settings files, and container isolation. The mode check ignores auto and bypassPermissions in project files, where they have no effect, and reports "plan" separately (set useAutoModeDuringPlan to false in your user settings to turn off auto mode during plan). It does not cover MDM, server-managed settings or command-line flags, and in VS Code the initial mode is set with claudeCode.initialPermissionMode. Run it without sudo from the project root with `bash audit_agent_setup.sh .`, then check the effective configuration with /status inside Claude Code.

File: [`audit_agent_setup.sh`](./audit_agent_setup.sh)

## Claude Code project settings: explicit confirmations and secrets excluded

Example .claude/settings.json that keeps the agent in confirmation mode, so interactive terminal sessions do not start in auto mode (the default where the model supports it). It also denies read access to .env files and secret folders and asks for confirmation before network or publishing commands; in VS Code, set claudeCode.initialPermissionMode to "default" in the extension's user settings, which takes precedence over the last mode you chose and over ~/.claude/settings.json. Bash rules use the documented form with a space (e.g. Bash(npm test *)), ':*' is only equivalent as a trailing suffix, and Read deny rules cover the built-in file tools and recognized shell commands like cat but not indirect reads such as grep -r, which need a sandbox or a secret manager. Remove the comments before saving it as settings.json, compare the keys with the documentation for your version, and run /permissions to check which rules are actually active.

File: [`claude-settings.example.jsonc`](./claude-settings.example.jsonc)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
