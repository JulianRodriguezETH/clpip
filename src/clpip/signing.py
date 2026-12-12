"""Signers for the claim batteries.

Testing claims (exp, nbf, aud...) needs a token with a VALID SIGNATURE and the
tampered claim: otherwise a correct verifier rejects it on the signature and
never gets to check the claim. The user provides their verifier's HMAC secret or
private key so clpip can sign the way its issuer would.
"""

from __future__ import annotations

from typing import Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .token import b64url_encode, encode_segment, hmac_sign

# (header, payload) -> compact JWS with a valid signature
Signer = Callable[[dict, dict], str]

_RSA_HASHES = {"RS256": hashes.SHA256, "RS384": hashes.SHA384, "RS512": hashes.SHA512}


def from_secret(secret: bytes, alg: str = "HS256") -> Signer:
    def sign(header: dict, payload: dict) -> str:
        h = dict(header)
        h["alg"] = alg
        return hmac_sign(h, payload, secret, alg)
    return sign


def from_private_key(pem: bytes, alg: str = "RS256") -> Signer:
    key = serialization.load_pem_private_key(pem, password=None)
    hash_cls = _RSA_HASHES.get(alg)
    if hash_cls is None:
        raise ValueError(f"unsupported RSA algorithm for signing: {alg}")

    def sign(header: dict, payload: dict) -> str:
        h = dict(header)
        h["alg"] = alg
        head_b64 = encode_segment(h)
        pay_b64 = encode_segment(payload)
        signing_input = f"{head_b64}.{pay_b64}".encode("ascii")
        sig = key.sign(signing_input, padding.PKCS1v15(), hash_cls())
        return f"{head_b64}.{pay_b64}.{b64url_encode(sig)}"
    return sign
