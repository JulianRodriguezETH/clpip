"""Ataque: ventana temporal (exp / nbf / iat correctamente tipados).

Tokens con firma valida pero fuera de su ventana de validez, para comprobar que
el verificador aplica las comprobaciones de tiempo. Requiere firmante.
"""

from __future__ import annotations

import time

from .base import Case, Context, register


@register("timing")
def generate(ctx: Context) -> list[Case]:
    if ctx.sign is None:
        return []

    now = int(time.time())
    base = dict(ctx.sample.payload)
    specs = [
        ("expired", {"exp": now - 3600}, "token expirado hace 1h"),
        ("nbf_future", {"nbf": now + 3600, "exp": now + 7200}, "nbf 1h en el futuro"),
        ("no_exp", {}, "sin exp (si tu politica exige exp)"),
        ("iat_future", {"iat": now + 3600, "exp": now + 7200}, "iat en el futuro"),
    ]

    cases: list[Case] = []
    for name, claims, desc in specs:
        payload = dict(base)
        for k in ("exp", "nbf", "iat"):
            payload.pop(k, None)
        payload.update(claims)
        token = ctx.sign({"typ": "JWT"}, payload)
        cases.append(Case(
            category="timing",
            name=f"timing/{name}",
            token=token,
            description=desc,
        ))
    return cases
