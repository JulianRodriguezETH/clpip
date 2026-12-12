"""Reading and building JWS by hand, for negative testing.

clpip does not use a JWT library to *build* tokens because a correct library
refuses to emit malformed ones - and this test bench needs exactly those cases
to verify that YOUR verifier rejects them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from dataclasses import dataclass

HMAC_HASHES = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


class TokenError(ValueError):
    """The received text is not a JWS that clpip can read."""


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except (binascii.Error, ValueError) as exc:
        raise TokenError(f"invalid base64url segment: {exc}") from exc


def encode_segment(obj: dict) -> str:
    """Serialize a JSON object compactly and encode it in base64url."""
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    return b64url_encode(raw.encode("utf-8"))


@dataclass(frozen=True)
class Token:
    """A compact JWS, already decoded.

    It also keeps the original base64url segments so they can be reused as-is:
    that way each attack changes only what it means to change.
    """

    header: dict
    payload: dict
    signature: bytes
    header_b64: str
    payload_b64: str
    signature_b64: str

    @property
    def alg(self) -> str:
        return str(self.header.get("alg", ""))

    @property
    def compact(self) -> str:
        return f"{self.header_b64}.{self.payload_b64}.{self.signature_b64}"


def parse(text: str) -> Token:
    """Read a compact JWS. It does not validate the signature: it just splits it."""
    text = text.strip()
    parts = text.split(".")
    if len(parts) == 5:
        raise TokenError("looks like a JWE (5 segments); clpip 0.1 only handles signed JWS")
    if len(parts) != 3:
        raise TokenError(
            f"a JWS has 3 dot-separated segments; this one has {len(parts)}"
        )

    header_b64, payload_b64, signature_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
        payload = json.loads(b64url_decode(payload_b64))
    except json.JSONDecodeError as exc:
        raise TokenError(f"header or payload is not valid JSON: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenError("header and payload must be JSON objects")

    return Token(
        header=header,
        payload=payload,
        signature=b64url_decode(signature_b64),
        header_b64=header_b64,
        payload_b64=payload_b64,
        signature_b64=signature_b64,
    )


def build(header: dict, payload: dict, signature: bytes) -> str:
    """Assemble a compact JWS from its three pieces."""
    h = encode_segment(header)
    p = encode_segment(payload)
    s = b64url_encode(signature)
    return f"{h}.{p}.{s}"


def hmac_sign(header: dict, payload: dict, key: bytes, alg: str) -> str:
    """Sign with HMAC. Used by the algorithm-confusion attacks."""
    hash_fn = HMAC_HASHES.get(alg)
    if hash_fn is None:
        raise TokenError(f"unsupported HMAC algorithm: {alg}")
    signing_input = f"{encode_segment(header)}.{encode_segment(payload)}".encode("ascii")
    mac = hmac.new(key, signing_input, hash_fn).digest()
    return build(header, payload, mac)
