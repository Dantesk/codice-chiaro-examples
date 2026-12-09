# 12 defenses bypassed. So what?

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/agenti-ai-mai-tutti-e-tre-insieme/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7534225739555065856/) · [Instagram post](https://www.instagram.com/p/DgvIojHGzjb/)

## Agent inventory based on the Rule of Two

A YAML file that lists each agent with its three properties (A, B, C) and the mitigations it has. The audit script reads this file as input. Copy it, replace the sample agents with your own and keep it under version control in your repository, so every change goes through a PR. The email-triage agent is deliberately a 3-of-3 case that needs redesigning. crm-responder counts as having no untrusted input only because it receives structured fields validated against a schema (a category from a closed list, a customer ID, an intent) and never free text. If you pass it a free-text summary written by the model, set untrusted_input: true and the script will flag it.

File: [`agents-inventory.yaml`](./agents-inventory.yaml)

## Audit script: find agents that have all three properties

Reads the YAML inventory and flags agents that violate the Rule of Two. When an agent has A+B+C and its mitigations are incomplete, the script names the missing ones (human approval, egress allowlist) and exits with code 1, so you can use it as a blocking check in CI. An unreadable or malformed file (invalid YAML, a root that is not a mapping, a missing or non-list 'agents' key, or an agent that is not a mapping) exits with code 2 instead of a traceback. To try it, run `pip install pyyaml` and then `python rule_of_two_audit.py agents-inventory.yaml`. With the sample inventory it exits with 1 because of email-triage.

File: [`rule_of_two_audit.py`](./rule_of_two_audit.py)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
