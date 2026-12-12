"""Attack: zero-length HMAC key.

Some libraries, given a JWK like {"kty":"oct","k":""}, end up verifying with an
empty key. clpip signs with HMAC and a zero-length key to check that YOUR
verifier does not accept that. It needs no real secret.
"""

from __future__ import annotations

from ..token import hmac_sign
from .base import Case, Context, register


@register("empty_key")
def generate(ctx: Context) -> list[Case]:
    cases: list[Case] = []
    for alg in ("HS256", "HS384", "HS512"):
        header = {"alg": alg, "typ": "JWT"}
        token = hmac_sign(header, ctx.sample.payload, b"", alg)
        cases.append(Case(
            category="empty_key",
            name=f"empty_key/{alg}",
            token=token,
            description=f"HMAC {alg} signed with a zero-length key",
        ))
    return cases
