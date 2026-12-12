"""Attack: time window (exp / nbf / iat correctly typed).

Validly signed tokens that are outside their validity window, to check that the
verifier applies the time checks. Requires a signer.
"""

from __future__ import annotations

import time

from .base import Case, Context, register


@register("timing")
def generate(ctx: Context) -> list[Case]:
    if ctx.sign is None:
        return []

    now = int(time.time())
    base = dict(ctx.sample.payload)
    specs = [
        ("expired", {"exp": now - 3600}, "token expired 1h ago"),
        ("nbf_future", {"nbf": now + 3600, "exp": now + 7200}, "nbf 1h in the future"),
        ("no_exp", {}, "no exp (if your policy requires exp)"),
        ("iat_future", {"iat": now + 3600, "exp": now + 7200}, "iat in the future"),
    ]

    cases: list[Case] = []
    for name, claims, desc in specs:
        payload = dict(base)
        for k in ("exp", "nbf", "iat"):
            payload.pop(k, None)
        payload.update(claims)
        token = ctx.sign({"typ": "JWT"}, payload)
        cases.append(Case(
            category="timing",
            name=f"timing/{name}",
            token=token,
            description=desc,
        ))
    return cases
