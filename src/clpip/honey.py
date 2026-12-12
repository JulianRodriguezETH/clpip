"""Honeytokens JWT: tokens señuelo para detectar intrusiones.

Un honeytoken es un JWT con aspecto de credencial valiosa, firmado con una CLAVE
TRAMPA dedicada (nunca la clave real de tu aplicacion). Se planta donde un
atacante husmearia (repos, logs, .env, localStorage). Ningun usuario legitimo lo
tiene, asi que si alguien lo presenta a tu API, es una señal de intrusion.

Uso en produccion: en cada peticion, ademas de tu verificacion normal, llama a
`is_honeytoken(token, trap_key)`. Si devuelve un id, dispara tu alerta. Un
honeytoken NO valida contra tu clave real, asi que nunca concede acceso; solo
sirve de alarma.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from .token import TokenError, b64url_decode, encode_segment, hmac_sign, parse

# Claim marcador: permite distinguir un honeytoken nuestro de cualquier otro
# token que, por accidente, se firmara con la misma clave.
MARKER_CLAIM = "clpip_canary"
MARKER_VALUE = "v1"


def new_trap_key() -> str:
    """Genera una clave trampa de alta entropia (hex). Guardala como secreto."""
    return secrets.token_hex(32)


@dataclass(frozen=True)
class Honeytoken:
    id: str
    token: str


def mint(trap_key: str, template: dict | None = None, lifetime_days: int = 365) -> Honeytoken:
    """Crea un honeytoken firmado con la clave trampa.

    `template` deja personalizar los claims visibles (sub, role, iss...) para que
    el señuelo resulte tentador. El id va en `jti` y tambien se devuelve aparte.
    """
    honey_id = secrets.token_hex(8)
    now = int(time.time())
    payload = {
        "sub": "svc-admin",
        "role": "admin",
        "iss": "https://auth.interno.example",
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
    """Devuelve el id del honeytoken si el token es uno nuestro; si no, None.

    Comprueba, en tiempo constante, que la firma HMAC corresponde a ALGUNA de las
    claves trampa y que lleva el claim marcador. Acepta varias claves para poder
    ROTAR la clave sin dejar ciegos los señuelos ya plantados con la anterior. No
    valida exp: un señuelo caducado que alguien presenta sigue siendo intrusion.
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
