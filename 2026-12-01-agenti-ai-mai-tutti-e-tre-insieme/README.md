# AI Agents: Never All Three at Once

Track: **AI & security** · 2026-12-01 · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7534225739555065856/)

## Agent inventory based on the Rule of Two

A YAML file that lists each agent with its three properties (A, B, C) and the mitigations in place. The audit script reads it as input. Copy it, replace the sample agents with your own, and keep it under version control in the repository so that every change goes through a PR.

File: [`agents-inventory.yaml`](./agents-inventory.yaml)

## Audit script: find agents that have all three properties

Reads the YAML inventory and flags the agents that have all three Rule of Two properties. It reports them as warnings when mitigations are in place and as violations when they are not. It exits with code 1 if it finds any unmitigated violations, so you can use it as a CI check. To try it, run `pip install pyyaml` and then `python rule_of_two_audit.py agents-inventory.yaml`.

File: [`rule_of_two_audit.py`](./rule_of_two_audit.py)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
