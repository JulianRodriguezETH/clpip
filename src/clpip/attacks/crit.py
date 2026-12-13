"""Attack: 'crit' header handling (RFC 7515 section 4.1.11).

The 'crit' (critical) header lists header parameters the recipient MUST
understand and process; if it finds one it does not understand, it MUST reject
the token. Many JWT libraries ignore 'crit' entirely, which lets an attacker
smuggle header semantics past the verifier.

Every case here is VALIDLY SIGNED (so a correct verifier reaches the 'crit'
check instead of failing on the signature) and must be rejected on 'crit'
grounds. Needs a signer.
"""

from __future__ import annotations

from .base import Case, Context, register


@register("crit")
def generate(ctx: Context) -> list[Case]:
    if ctx.sign is None:
        return []

    payload = dict(ctx.sample.payload)
    specs = [
        ("unknown", {"crit": ["clpip-ext"], "clpip-ext": True},
         "crit lists an extension the verifier cannot understand"),
        ("empty", {"crit": []},
         "crit is an empty array (not allowed by RFC 7515)"),
        ("standard_header", {"crit": ["alg"]},
         "crit lists a registered header (alg), which is not allowed"),
        ("missing_param", {"crit": ["clpip-ext"]},
         "crit names a header parameter that is absent from the token"),
        ("b64_false", {"crit": ["b64"], "b64": False},
         "crit requires unencoded-payload support (RFC 7797)"),
    ]

    cases: list[Case] = []
    for name, extra, desc in specs:
        header = {"typ": "JWT"}
        header.update(extra)
        cases.append(Case(
            category="crit",
            name=f"crit/{name}",
            token=ctx.sign(header, payload),
            description=desc,
        ))
    return cases
