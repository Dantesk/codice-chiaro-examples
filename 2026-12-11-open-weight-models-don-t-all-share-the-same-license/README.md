# Open-weight models don't all share the same license

Track: **AI & security** · 2026-12-11 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/open-weight-non-significa-stessa-licenza/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7538529144209448960/)

## AI model registry (license, revision, origin, use)

YAML template for an internal model registry. It has one entry per model and revision, recording the license tier, pinned SHA, origin, deployment mode and intended use, plus references to the legal review, DPIA and behavior tests. It contains three entries with local weights and one hosted API. The Kimi K2 entry is deliberately left 'pending' so the audit shows an error. Copy the file and replace the placeholders with your own values.

File: [`model-registry.yaml`](./model-registry.yaml)

## Automated model registry audit

Python script that validates the model registry and flags anything that needs human review. It checks for:
- licenses that are unknown or not yet read
- 'conditional' and 'custom' licenses without legal approval
- local weights that aren't pinned to a SHA or that use pickle formats
- APIs hosted outside the EU/EEA with no DPIA or transfer mechanism
- redistributed models, or fine-tuned models used outside the company, with no assessment of AI Act provider status
- overdue reviews

YAML timestamps are handled correctly. Non-scalar fields (lists or mappings) and future dates no longer crash the script, and future dates are reported as errors. To try it, run `pip install pyyaml` and then `python audit_model_registry.py model-registry.yaml`. With the example registry, the Kimi K2 entry is reported as FAIL and the script exits with code 1, so you can use it as a CI gate.

File: [`audit_model_registry.py`](./audit_model_registry.py)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
