# A .pth File That Steals Credentials

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/un-file-pth-che-ruba-credenziali/)

## Auditing .pth files and lockfiles for agent-framework 1.26.1/1.26.2

This script looks for the compromised agent-framework versions in lockfiles, requirements files and dist-info folders. It also reports .pth files that contain executable lines. Run it with 'python3 -I -S' from a clean machine against a mounted disk or image: with -S, Python does not process .pth files, so the audit cannot trigger a planted payload. Example: python3 -I -S audit_agent_framework.py /mnt/runner /path/to/project. It exits with code 1 if it finds anything that needs review.

File: [`audit_agent_framework.py`](./audit_agent_framework.py)

## Cooldown and blocking compromised versions with Dependabot

Dependabot configuration for the pip ecosystem. Pull requests for new versions only arrive a few days after publication, and agent-framework releases 1.26.1 and 1.26.2 are explicitly excluded. Copy the file to .github/dependabot.yml and check under Insights > Dependency graph > Dependabot that it is parsed correctly. The cooldown applies to Dependabot PRs, not to manual 'pip install' runs: combine it with hashed lockfiles and installs from the lockfile in CI.

File: [`dependabot.yml`](./dependabot.yml)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
