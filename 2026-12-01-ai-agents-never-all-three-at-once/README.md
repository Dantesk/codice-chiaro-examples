# AI Agents: Never All Three at Once

Track: **AI & security** · 2026-12-01 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/agenti-ai-mai-tutti-e-tre-insieme/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7534225739555065856/)

## Agent inventory based on the Rule of Two

A YAML file that describes each agent with its three properties (A, B, C) and its mitigations. It is the input for the audit script. Copy it, replace the sample agents with your own and keep it under version control in the repository so that every change goes through a PR. The email-triage agent is deliberately the 3-of-3 case that needs redesigning. crm-responder has no untrusted input only because it receives structured fields validated against a schema (a category from a closed list, a customer ID, an intent), never free text. If you pass it a free-text summary written by the model, set untrusted_input: true and the script will flag it.

File: [`agents-inventory.yaml`](./agents-inventory.yaml)

## Audit script: find agents that have all three properties

Reads the YAML inventory and flags agents that violate the Rule of Two. If an agent has A+B+C and its mitigations are incomplete, the script reports which mitigations are missing (human approval, egress allowlist or both) and exits with code 1, so you can use it as a blocking check in CI. An unreadable or malformed file (invalid YAML, a root that isn't a mapping, agents that aren't mappings, or a missing 'agents' list) exits with code 2 instead of printing a traceback. To try it, run `pip install pyyaml` and then `python rule_of_two_audit.py agents-inventory.yaml`. The sample inventory exits with code 1 because of email-triage.

File: [`rule_of_two_audit.py`](./rule_of_two_audit.py)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
