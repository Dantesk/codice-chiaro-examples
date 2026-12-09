#!/usr/bin/env python3
"""
Audit an AI agent inventory against Meta's "Agents Rule of Two".

Usage:
    pip install pyyaml
    python rule_of_two_audit.py agents-inventory.yaml

Exit codes:
    0 = no agent combines A+B+C without complete mitigations
    1 = at least one agent combines A+B+C without complete mitigations (block the PR)
    2 = invalid usage or malformed input file
"""
import sys

import yaml

# The three Rule of Two properties with a readable label
PROPERTIES = {
    "untrusted_input": "A - untrusted input",
    "sensitive_access": "B - sensitive data/systems",
    "external_action": "C - external actions",
}

# Mitigations required when an agent has all three properties
MITIGATIONS = {
    "human_approval_for_irreversible": "human approval",
    "egress_allowlist": "egress allowlist",
}


def load_inventory(path: str) -> list:
    """Load the inventory with safe_load (never yaml.load on external files)."""
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("invalid YAML root: expected a mapping with an 'agents' key")
    agents = data.get("agents")
    if not isinstance(agents, list):
        raise ValueError("the file must contain an 'agents' list")
    if not all(isinstance(agent, dict) for agent in agents):
        raise ValueError("each agent must be a mapping")
    return agents


def audit(agents: list) -> int:
    blocking = 0
    # Header of the agents x properties table
    print(f"{'AGENT':<22} A  B  C  VERDICT")
    print("-" * 78)
    for agent in agents:
        name = str(agent.get("name", "<unnamed>"))
        # Assume the worst case: a property counts as present unless it is
        # explicitly the boolean false (missing keys, empty/null values and
        # quoted strings such as "false" all count as True)
        flags = {key: agent.get(key) is not False for key in PROPERTIES}
        marks = "  ".join("X" if flags[k] else "." for k in PROPERTIES)

        if all(flags.values()):
            mit = agent.get("mitigations")
            mit = mit if isinstance(mit, dict) else {}
            # A mitigation counts only if it is explicitly the boolean true
            # (missing keys, null values and quoted strings such as "true" do not count)
            missing = [
                label for key, label in MITIGATIONS.items()
                if mit.get(key) is not True
            ]
            if not missing:
                verdict = "WARNING: A+B+C with mitigations, review"
            else:
                verdict = (
                    "VIOLATION: A+B+C with incomplete mitigations "
                    f"(missing: {', '.join(missing)})"
                )
                blocking += 1
        else:
            verdict = "ok (at most 2 properties)"
        print(f"{name:<22} {marks}  {verdict}")

    print("-" * 78)
    print(f"Agents analyzed: {len(agents)} | blocking violations: {blocking}")
    return blocking


def main() -> None:
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    try:
        agents = load_inventory(sys.argv[1])
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"Inventory file error: {exc}")
        sys.exit(2)
    sys.exit(1 if audit(agents) else 0)


if __name__ == "__main__":
    main()
