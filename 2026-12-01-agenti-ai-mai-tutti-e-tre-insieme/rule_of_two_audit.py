#!/usr/bin/env python3
"""
Audit an AI agent inventory against the "Agents Rule of Two".

Usage:
    pip install pyyaml
    python rule_of_two_audit.py agents-inventory.yaml

Exit codes:
    0 = no agent has A+B+C without mitigations
    1 = at least one agent has A+B+C and no mitigations (block the PR)
    2 = error in the input file
"""
import sys

import yaml

# The three Rule of Two properties, with a human-readable label
PROPERTIES = {
    "untrusted_input": "A - untrusted input",
    "sensitive_access": "B - sensitive data/systems",
    "external_action": "C - external actions",
}


def load_inventory(path: str) -> list:
    """Load the inventory with safe_load (never use yaml.load on external files)."""
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    agents = data.get("agents")
    if not isinstance(agents, list):
        raise ValueError("the file must contain an 'agents' list")
    return agents


def audit(agents: list) -> int:
    blocking = 0
    # Header of the agents x properties table
    print(f"{'AGENT':<22} A  B  C  RESULT")
    print("-" * 60)
    for agent in agents:
        name = str(agent.get("name", "<unnamed>"))
        # Missing values are treated as True: without data, assume the worst case
        flags = {key: bool(agent.get(key, True)) for key in PROPERTIES}
        marks = "  ".join("X" if flags[k] else "." for k in PROPERTIES)

        if all(flags.values()):
            mit = agent.get("mitigations") or {}
            human = bool(mit.get("human_approval_for_irreversible", False))
            egress = bool(mit.get("egress_allowlist", False))
            if human and egress:
                verdict = "WARNING: A+B+C with mitigations, review required"
            else:
                verdict = "VIOLATION: A+B+C without mitigations"
                blocking += 1
        else:
            verdict = "ok (2 properties at most)"
        print(f"{name:<22} {marks}  {verdict}")

    print("-" * 60)
    print(f"Agents analyzed: {len(agents)} | blocking violations: {blocking}")
    return blocking


def main() -> None:
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    try:
        agents = load_inventory(sys.argv[1])
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"Error reading the inventory file: {exc}")
        sys.exit(2)
    sys.exit(1 if audit(agents) else 0)


if __name__ == "__main__":
    main()
