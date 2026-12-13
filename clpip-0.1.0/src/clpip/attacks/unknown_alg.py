"""Attack: unknown or malformed 'alg' values.

A verifier should accept only the algorithms it expects and reject any other
value. Invented variants, with spaces and changed case, are tried, each with a
garbage signature. It needs no secret or key.
"""

from __future__ import annotations

from ..token import encode_segment
from .base import Case, Context, register

_FAKES = ["HS1", "none256", "RS256 ", "ES256K", "XX", "HMAC-SHA256", "rs256", ""]


@register("unknown_alg")
def generate(ctx: Context) -> list[Case]:
    cases: list[Case] = []
    payload_b64 = ctx.sample.payload_b64
    for alg in _FAKES:
        header = dict(ctx.sample.header)
        header["alg"] = alg
        token = f"{encode_segment(header)}.{payload_b64}.ZGVhZGJlZWY"
        label = alg.strip() or "blank"
        cases.append(Case(
            category="unknown_alg",
            name=f"unknown_alg/{label}",
            token=token,
            description=f"unknown alg: {alg!r}",
        ))
    return cases
