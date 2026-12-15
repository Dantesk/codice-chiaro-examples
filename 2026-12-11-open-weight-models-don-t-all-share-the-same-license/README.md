# Open-weight does not mean open source: an AI model registry and its audit script

Track: **AI & security** · 2026-12-11 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/open-weight-non-significa-stessa-licenza/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7538529144209448960/) · [Instagram post](https://www.instagram.com/p/Dg9qa_ojgXk/)

## AI model registry (license, revision, origin, use)

YAML template for an internal model registry with one entry per model and revision. Each entry records the license tier, pinned SHA, origin, deployment mode, intended use, and references to legal review, the DPIA and behavior tests. It has three entries with local weights and one hosted API. The Kimi K2 entry is deliberately left 'pending' to show how the audit reports an error. Copy it and replace the placeholders with your own values.

File: [`model-registry.yaml`](./model-registry.yaml)

## Automated audit of the model registry

Python script that validates the model registry and reports what needs human review. It checks for:
- unknown or unread licenses
- conditional or custom licenses without legal approval
- local weights that aren't pinned to a SHA or that use pickle-based formats
- APIs hosted outside the EU/EEA without a DPIA or a transfer mechanism
- fine-tuned or redistributed models with no assessment of AI Act provider status
- reviews older than --max-review-age-days

It handles YAML timestamps correctly, and it reports non-scalar fields (lists or mappings) and future dates as errors instead of crashing. To try it, run `pip install pyyaml` and then `python audit_model_registry.py model-registry.yaml`. With the example registry, the Kimi K2 entry is marked FAIL and the script exits with code 1, so you can use it as a CI gate.

File: [`audit_model_registry.py`](./audit_model_registry.py)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
