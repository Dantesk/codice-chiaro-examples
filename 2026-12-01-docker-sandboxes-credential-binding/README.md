# The VM Held, the Policy Didn't

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/la-vm-ha-retto-la-policy-no/)

## Checking the Docker Sandboxes (sbx) version

Checks whether the installed sbx version falls within the range vulnerable to CVE-2026-136998 (0.43.0 up to, but not including, 0.55.0). Use it on developer workstations or in an inventory script. Try it: `./check_sbx_version.sh`, or pass the version manually, e.g. `./check_sbx_version.sh 0.50.2`.

File: [`check_sbx_version.sh`](./check_sbx_version.sh)

## Principle: binding a credential approval to destination and version

A teaching example (not Docker's code) of how a credential-injecting proxy should validate every request: the service, destination domain and kit digest must all match what was approved. Useful if you are building your own agent harness. Try it with `python3 -I credential_binding.py`: the second and third requests are blocked.

File: [`credential_binding.py`](./credential_binding.py)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
