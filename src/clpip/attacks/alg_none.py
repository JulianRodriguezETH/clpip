"""Attack: 'none' algorithm.

A correct verifier must never accept a token whose header declares it has no
signature. The classic trap is that the 'none' check is literal and does not
consider case variants (nOnE, NONE, None), so all of them are tried. Each case
carries the sample token's payload but without a valid signature.
"""

from __future__ import annotations

from ..token import encode_segment
from .base import Case, Context, register

_NONE_VARIANTS = ["none", "None", "NONE", "nOnE", "nonE", "NoNe"]


def _unsigned(header: dict, payload_b64: str, sig: str) -> str:
    return f"{encode_segment(header)}.{payload_b64}.{sig}"


@register("alg_none")
def generate(ctx: Context) -> list[Case]:
    cases: list[Case] = []
    payload_b64 = ctx.sample.payload_b64

    for variant in _NONE_VARIANTS:
        header = dict(ctx.sample.header)
        header["alg"] = variant
        # Variant A: no third signature segment (empty signature).
        cases.append(Case(
            category="alg_none",
            name=f"alg_none/empty_sig_{variant}",
            token=_unsigned(header, payload_b64, ""),
            description=f"alg='{variant}' with an empty signature",
        ))
        # Variant B: with a garbage signature, in case the verifier requires
        # the third segment to exist but does not check the algorithm.
        cases.append(Case(
            category="alg_none",
            name=f"alg_none/garbage_sig_{variant}",
            token=_unsigned(header, payload_b64, "ZGVhZGJlZWY"),
            description=f"alg='{variant}' with a garbage signature",
        ))
    return cases
