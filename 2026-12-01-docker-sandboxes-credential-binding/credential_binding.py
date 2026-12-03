"""
Teaching example: checking a credential approval in an agent harness.

Principle that emerged from CVE-2026-136998 (Docker Sandboxes):
  an approval tied only to the service NAME is not enough.
  It must also be tied to the DESTINATION (domain) and to the VERSION of the code using it
  (e.g. the kit's digest/commit). If any of the three changes, a new approval is required.

This is NOT Docker's code: it is a simplified model to illustrate the logic.
"""

from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Approval:
    service: str              # logical service name, e.g. "llm-provider"
    allowed_hosts: frozenset  # domains approved by the user
    kit_digest: str           # commit/digest of the approved kit


# Approvals recorded at consent time (placeholders, no real secrets)
APPROVALS = {
    "llm-provider": Approval(
        service="llm-provider",
        allowed_hosts=frozenset({"api.example-llm.com"}),
        kit_digest="sha256:1111aaaa",
    ),
}


def may_inject(service: str, url: str, kit_digest: str) -> tuple[bool, str]:
    """Decides whether the proxy may replace the placeholder with the real key."""
    approval = APPROVALS.get(service)
    if approval is None:
        return False, "no approval for this service"

    # 1) Destination: the domain must be one of the approved ones (exact match)
    host = (urlsplit(url).hostname or "").lower()
    if host not in approval.allowed_hosts:
        return False, f"domain not approved: {host}"

    # 2) Version: the kit must be the approved one; if it changed, new consent is needed
    if kit_digest != approval.kit_digest:
        return False, "kit modified after approval: request new consent"

    # 3) HTTPS only to the approved destination
    if urlsplit(url).scheme != "https":
        return False, "scheme not allowed"

    return True, "ok"


if __name__ == "__main__":
    cases = [
        # Legitimate request: service, domain and kit all match
        ("llm-provider", "https://api.example-llm.com/v1/chat", "sha256:1111aaaa"),
        # Same service name but a different domain: must be blocked
        ("llm-provider", "https://other-server.example.net/v1/chat", "sha256:1111aaaa"),
        # Correct domain but updated kit: must ask for new consent
        ("llm-provider", "https://api.example-llm.com/v1/chat", "sha256:2222bbbb"),
    ]
    for service, url, digest in cases:
        ok, reason = may_inject(service, url, digest)
        outcome = "INJECT" if ok else "BLOCK "
        print(f"[{outcome}] {service} -> {url} ({digest}): {reason}")
