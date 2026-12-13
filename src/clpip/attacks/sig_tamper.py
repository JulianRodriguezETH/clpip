"""Attack: signature tampering.

Takes the valid sample token and alters ONLY its signature, to check that the
verifier actually verifies the signature cryptographically instead of merely
parsing the token (a surprisingly common bug in hand-rolled verifiers).

These cases need no public key and no signer: any change to a valid signature
must make verification fail, whatever the signing algorithm. That makes this the
one battery that always runs, even with just a sample token.
"""

from __future__ import annotations

from ..token import b64url_encode
from .base import Case, Context, register


@register("sig_tamper")
def generate(ctx: Context) -> list[Case]:
    t = ctx.sample
    head = f"{t.header_b64}.{t.payload_b64}"
    sig = t.signature  # raw signature bytes of the (valid) sample

    cases: list[Case] = []

    def add(name: str, sig_b64: str, desc: str) -> None:
        cases.append(Case(
            category="sig_tamper",
            name=f"sig_tamper/{name}",
            token=f"{head}.{sig_b64}",
            description=desc,
        ))

    # No signature at all: header.payload. must never be accepted.
    add("stripped", "", "valid header and payload with the signature removed")

    if sig:
        flipped = bytearray(sig)
        flipped[-1] ^= 0x01
        add("flipped_bit", b64url_encode(bytes(flipped)),
            "one bit flipped in an otherwise valid signature")
        add("truncated", b64url_encode(sig[: max(1, len(sig) // 2)]),
            "signature truncated to half its length")
        add("zeroed", b64url_encode(b"\x00" * len(sig)),
            "signature replaced by null bytes of the same length")
        add("extra_byte", b64url_encode(sig + b"\x00"),
            "a byte appended to a valid signature")

    return cases
