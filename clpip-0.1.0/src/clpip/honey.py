"""JWT honeytokens: decoy tokens to detect intrusions.

A honeytoken is a JWT that looks like a valuable credential, signed with a
dedicated TRAP KEY (never your application's real key). You plant it where an
attacker would snoop (repos, logs, .env, localStorage). No legitimate user has
one, so if someone presents it to your API, it is a sign of intrusion.

Production use: on every request, in addition to your normal verification, call
`is_honeytoken(token, trap_key)`. If it returns an id, fire your alert. A
honeytoken does NOT validate against your real key, so it never grants access;
it only serves as an alarm.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from .token import TokenError, b64url_decode, encode_segment, hmac_sign, parse

# Marker claim: lets us tell one of our honeytokens apart from any other token
# that, by accident, happened to be signed with the same key.
MARKER_CLAIM = "clpip_canary"
MARKER_VALUE = "v1"


def new_trap_key() -> str:
    """Generate a high-entropy trap key (hex). Store it as a secret."""
    return secrets.token_hex(32)


@dataclass(frozen=True)
class Honeytoken:
    id: str
    token: str


def mint(trap_key: str, template: dict | None = None, lifetime_days: int = 365) -> Honeytoken:
    """Create a honeytoken signed with the trap key.

    `template` lets you customize the visible claims (sub, role, iss...) so the
    decoy looks tempting. The id goes in `jti` and is also returned separately.
    """
    honey_id = secrets.token_hex(8)
    now = int(time.time())
    payload = {
        "sub": "svc-admin",
        "role": "admin",
        "iss": "https://auth.internal.example",
        **(template or {}),
        "jti": honey_id,
        "iat": now,
        "exp": now + lifetime_days * 86400,
        MARKER_CLAIM: MARKER_VALUE,
    }
    header = {"alg": "HS256", "typ": "JWT"}
    token = hmac_sign(header, payload, trap_key.encode("utf-8"), "HS256")
    return Honeytoken(id=honey_id, token=token)


def is_honeytoken(token: str, trap_key: str | list[str]) -> str | None:
    """Return the honeytoken id if the token is one of ours; otherwise None.

    Checks, in constant time, that the HMAC signature matches ANY of the trap
    keys and that it carries the marker claim. It accepts several keys so you can
    ROTATE the key without blinding the decoys already planted with the previous
    one. It does not validate exp: an expired decoy someone presents is still an
    intrusion.
    """
    keys = [trap_key] if isinstance(trap_key, str) else list(trap_key)
    try:
        parsed = parse(token)
    except TokenError:
        return None
    if parsed.alg != "HS256":
        return None
    if parsed.payload.get(MARKER_CLAIM) != MARKER_VALUE:
        return None

    signing_input = f"{parsed.header_b64}.{parsed.payload_b64}".encode("ascii")
    for key in keys:
        expected = hmac.new(key.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if hmac.compare_digest(expected, parsed.signature):
            return parsed.payload.get("jti")
    return None
