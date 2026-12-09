# The VM held. The keys didn't.

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/la-vm-ha-retto-la-policy-no/) · [Instagram post](https://www.instagram.com/p/Dguee27m7xM/)

## Checking the Docker Sandboxes (sbx) version

Checks whether the installed sbx version is in the range affected by CVE-2026-136998 (0.43.0 up to, but not including, 0.55.0). It runs 'sbx version' (documented in the release notes) and reads the number from the first line containing 'version'. A version passed manually is normalized the same way (e.g. 'v0.50.2' becomes '0.50.2'). Invalid input or sbx missing from PATH yields [WARN] with exit code 2. Try it: `./check_sbx_version.sh` or `./check_sbx_version.sh v0.50.2` (expected result: VULNERABLE).

File: [`check_sbx_version.sh`](./check_sbx_version.sh)

## The principle: bind a secret's approval to its destination and version

A teaching example (not Docker's code) of how a credential-injecting proxy should validate each request: the service, the destination domain and the kit digest must all match what was approved. It's useful if you're building your own agent harness. Try it with `python3 -I credential_binding.py`: the second and third requests are blocked.

File: [`credential_binding.py`](./credential_binding.py)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
