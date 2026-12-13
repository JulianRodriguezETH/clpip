"""Attack: audience and issuer (aud / iss).

A token legitimately issued for ANOTHER service must not be valid in yours.
Validly signed tokens with wrong or missing aud/iss are built to check that your
verifier rejects them. Requires a signer.
"""

from __future__ import annotations

import time

from .base import Case, Context, register

_OTHER = "https://other-service.example"


@register("audience")
def generate(ctx: Context) -> list[Case]:
    if ctx.sign is None:
        return []

    now = int(time.time())
    base = dict(ctx.sample.payload)
    specs = [
        ("wrong_aud", {"aud": _OTHER, "exp": now + 3600}, "aud of another service"),
        ("missing_aud", {"exp": now + 3600}, "no aud"),
        ("wrong_iss", {"iss": _OTHER, "exp": now + 3600}, "wrong iss"),
    ]

    cases: list[Case] = []
    for name, claims, desc in specs:
        payload = dict(base)
        payload.pop("aud", None)
        payload.update(claims)
        token = ctx.sign({"typ": "JWT"}, payload)
        cases.append(Case(
            category="audience",
            name=f"audience/{name}",
            token=token,
            description=desc,
        ))
    return cases
