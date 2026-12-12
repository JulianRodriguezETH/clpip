"""Attack: wrong JSON type in time claims (CVE-2026-25537).

When exp or nbf arrive with the wrong type (text instead of number), some
libraries mark the claim as 'unparseable' and treat it as 'absent', skipping the
check. clpip signs VALID tokens with wrong-typed exp/nbf whose value should block
access, to see whether your verifier rejects them anyway. Requires a signer
(--secret or --privkey).
"""

from __future__ import annotations

import time

from .base import Case, Context, register


@register("claim_types")
def generate(ctx: Context) -> list[Case]:
    if ctx.sign is None:
        return []

    now = int(time.time())
    base = dict(ctx.sample.payload)
    cases: list[Case] = []

    # expired exp, but wrong-typed: it should be rejected anyway.
    exp_variants = {
        "string": str(now - 3600),
        "null": None,
        "array": [now - 3600],
        "bool": True,
    }
    for label, value in exp_variants.items():
        payload = dict(base)
        payload["exp"] = value
        token = ctx.sign({"typ": "JWT"}, payload)
        cases.append(Case(
            category="claim_types",
            name=f"claim_types/exp_{label}",
            token=token,
            description=f"expired exp with type {label} (must be rejected)",
            cve="CVE-2026-25537",
        ))

    # nbf in the future (not yet valid), wrong-typed.
    nbf_variants = {"string": str(now + 3600), "null": None}
    for label, value in nbf_variants.items():
        payload = dict(base)
        payload["nbf"] = value
        payload["exp"] = now + 7200
        token = ctx.sign({"typ": "JWT"}, payload)
        cases.append(Case(
            category="claim_types",
            name=f"claim_types/nbf_{label}",
            token=token,
            description=f"future nbf with type {label} (must be rejected)",
            cve="CVE-2026-25537",
        ))
    return cases
