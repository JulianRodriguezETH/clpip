"""Ataque: clave HMAC de longitud cero.

Algunas librerias, ante un JWK como {"kty":"oct","k":""}, terminan verificando
con una clave vacia. clpip firma con HMAC y clave de longitud cero para
comprobar que TU verificador no acepta eso. No necesita secreto real.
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
            description=f"HMAC {alg} firmado con clave de longitud cero",
        ))
    return cases
