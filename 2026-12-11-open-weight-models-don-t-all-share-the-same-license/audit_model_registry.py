#!/usr/bin/env python3
"""Audit an internal registry of open-weight and hosted AI models.

Checks every entry for the governance fields a tech lead needs before
approving a model: license tier, pinned revision, origin, deployment mode
and intended use. This is not legal advice: the script only flags entries
that need a human (legal, privacy or security) review.

Usage:
    pip install pyyaml
    python audit_model_registry.py model-registry.yaml [--max-review-age-days 180]

Exit codes: 0 = no errors, 1 = errors found, 2 = invalid input.
"""

import argparse
import re
import sys
from datetime import date, datetime

try:
    import yaml
except ImportError:
    sys.stderr.write("PyYAML is required: pip install pyyaml\n")
    sys.exit(2)

# EU member states plus EEA countries (ISO 3166-1 alpha-2).
EU_EEA = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
    "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK",
    "SI", "ES", "SE", "IS", "LI", "NO",
}
LICENSE_TIERS = {"permissive", "conditional", "custom"}
DEPLOYMENTS = {"local", "hosted_api"}
USES = {"internal", "customer_facing", "redistributed"}
# Formats based on Python pickle can execute code when loaded.
UNSAFE_FORMATS = {"pickle", "pkl", "pt", "pth", "bin", "ckpt"}
UNKNOWN_VALUES = {"", "unknown", "tbd", "n/a", "none"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REQUIRED_FIELDS = [
    "id", "source", "revision", "license", "origin",
    "deployment", "use", "owner", "last_review",
]


def parse_date(value):
    """Return a date from a YAML date/timestamp or an ISO string, or None if invalid.

    YAML timestamps (e.g. 2026-12-01 10:00:00) are loaded as datetime, which is
    a subclass of date: convert them to a plain date so that subtracting them
    from date.today() does not raise TypeError.
    """
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def is_valid_choice(value, choices):
    """Return True only for a string that belongs to the allowed choices.

    Lists or mappings in the YAML are unhashable: testing them with 'in'
    against a set would raise TypeError, so non-strings are rejected first.
    """
    return isinstance(value, str) and value in choices


def get_mapping(entry, key, errors):
    """Return entry[key] if it is a mapping, {} if absent; flag any other type."""
    value = entry.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        errors.append(f"{key} must be a mapping")
        return {}
    return value


def check_license(entry, errors, warnings):
    lic = entry["license"]
    if not isinstance(lic, dict):
        errors.append("license must be a mapping with 'name' and 'tier'")
        return
    name = str(lic.get("name", "")).strip()
    if name.lower() in UNKNOWN_VALUES:
        errors.append("license is unknown: read the LICENSE file of the pinned revision")
    tier = lic.get("tier")
    if not is_valid_choice(tier, LICENSE_TIERS):
        errors.append(f"license.tier must be a string, one of {sorted(LICENSE_TIERS)}")
        tier = None
    if not lic.get("license_file_reviewed"):
        errors.append("the LICENSE file of the pinned revision has not been reviewed")
    if tier in {"conditional", "custom"}:
        legal_review = get_mapping(entry, "legal_review", errors)
        status = legal_review.get("status")
        if status != "approved":
            errors.append(
                f"license tier '{tier}' requires an approved legal review "
                f"(current status: {status or 'none'})"
            )
    if "llama" in name.lower() and is_valid_choice(entry.get("use"), {"customer_facing", "redistributed"}):
        warnings.append(
            "Llama license: products must display 'Built with Llama' and distributed "
            "derivative models must have names starting with 'Llama'"
        )


def check_deployment(entry, max_age_days, today, errors, warnings):
    deployment = entry["deployment"]
    if deployment == "hosted_api":
        region = str(entry.get("hosting_region", "")).strip().upper()
        if not region:
            errors.append("hosted_api entries must declare hosting_region (ISO country code)")
        elif region not in EU_EEA:
            privacy = get_mapping(entry, "privacy", errors)
            if not privacy.get("dpia_ref"):
                errors.append(f"hosting region {region} is outside the EU/EEA: a DPIA reference is required")
            if not privacy.get("transfer_mechanism"):
                errors.append(f"hosting region {region} is outside the EU/EEA: declare the data transfer mechanism")
    elif deployment == "local":
        revision = str(entry["revision"]).strip().lower()
        if not SHA_RE.match(revision):
            errors.append("local weights must be pinned to a full 40-character commit SHA, not a branch or tag")
        evaluation = get_mapping(entry, "evaluation", errors)
        tested = parse_date(evaluation.get("behavior_tests_date"))
        if tested is None:
            errors.append("local weights need behavior tests (bias, refusals, insecure code) before approval")
        elif tested > today:
            errors.append("behavior_tests_date is in the future: check the date for typos")
        elif (today - tested).days > max_age_days:
            warnings.append(f"behavior tests are older than {max_age_days} days")
        fmt = str(entry.get("weights_format", "")).strip().lower()
        if not fmt:
            warnings.append("weights_format is not declared")
        elif fmt in UNSAFE_FORMATS:
            errors.append(f"weights_format '{fmt}' can execute code on load: use safetensors or GGUF")


def check_ai_act_role(entry, errors, warnings):
    use = entry["use"]
    if not isinstance(use, str):
        return  # already reported as an invalid 'use' value
    ai_act = get_mapping(entry, "ai_act", errors)
    fine_tuned = bool(entry.get("fine_tuned"))
    if use == "redistributed" or (fine_tuned and use != "internal"):
        if not ai_act.get("provider_assessment"):
            errors.append(
                "fine-tuned or redistributed model: document a legal assessment of "
                "AI Act provider status (ai_act.provider_assessment)"
            )
    if use == "customer_facing" and not ai_act.get("article_50_checked"):
        warnings.append("customer-facing use: check AI Act Article 50 transparency duties")


def audit_entry(entry, max_age_days, today):
    """Return (errors, warnings) for a single registry entry."""
    errors, warnings = [], []
    if not isinstance(entry, dict):
        return ["entry is not a mapping"], warnings

    missing = [f for f in REQUIRED_FIELDS if entry.get(f) in (None, "", {})]
    if missing:
        errors.append("missing required fields: " + ", ".join(missing))
        return errors, warnings

    if not isinstance(entry["id"], str):
        errors.append("id must be a string")
    if not is_valid_choice(entry["deployment"], DEPLOYMENTS):
        errors.append(f"deployment must be a string, one of {sorted(DEPLOYMENTS)}")
    if not is_valid_choice(entry["use"], USES):
        errors.append(f"use must be a string, one of {sorted(USES)}")

    origin = entry["origin"]
    if not isinstance(origin, dict) or not origin.get("developer") or not origin.get("jurisdiction"):
        errors.append("origin must include 'developer' and 'jurisdiction'")

    check_license(entry, errors, warnings)
    check_deployment(entry, max_age_days, today, errors, warnings)
    check_ai_act_role(entry, errors, warnings)

    reviewed = parse_date(entry["last_review"])
    if reviewed is None:
        errors.append("last_review is not a valid ISO date (YYYY-MM-DD)")
    elif reviewed > today:
        errors.append("last_review is in the future: check the date for typos")
    elif (today - reviewed).days > max_age_days:
        warnings.append(f"last review is older than {max_age_days} days: re-check license and revision")

    return errors, warnings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Audit an internal AI model registry.")
    parser.add_argument("registry", help="path to the registry YAML file")
    parser.add_argument("--max-review-age-days", type=int, default=180,
                        help="maximum age of reviews and behavior tests (default: 180)")
    args = parser.parse_args(argv)

    try:
        with open(args.registry, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError) as exc:
        print(f"Cannot read registry: {exc}", file=sys.stderr)
        return 2

    models = data.get("models") if isinstance(data, dict) else None
    if not isinstance(models, list) or not models:
        print("Registry must contain a non-empty 'models' list", file=sys.stderr)
        return 2

    today = date.today()
    total_errors = 0
    total_warnings = 0
    seen_ids = set()

    for index, entry in enumerate(models, start=1):
        model_id = entry.get("id") if isinstance(entry, dict) else None
        # Only non-empty strings are usable as ids; other types are reported by audit_entry.
        valid_id = model_id if isinstance(model_id, str) and model_id else None
        label = valid_id or f"entry #{index}"
        errors, warnings = audit_entry(entry, args.max_review_age_days, today)
        if valid_id:
            if valid_id in seen_ids:
                errors.append("duplicate id")
            seen_ids.add(valid_id)

        status = "FAIL" if errors else ("WARN" if warnings else "OK")
        print(f"[{status}] {label}")
        for message in errors:
            print(f"    error: {message}")
        for message in warnings:
            print(f"    warning: {message}")
        total_errors += len(errors)
        total_warnings += len(warnings)

    print(f"\nSummary: {len(models)} models, {total_errors} errors, {total_warnings} warnings")
    return 1 if total_errors else 0


if __name__ == "__main__":
    sys.exit(main())
