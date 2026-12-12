"""Ataque: destinatario y emisor (aud / iss).

Un token legitimo para OTRO servicio no debe valer en el tuyo. Se firman tokens
validos con aud/iss equivocados o ausentes para comprobar que tu verificador los
rechaza. Requiere firmante.
"""

from __future__ import annotations

import time

from .base import Case, Context, register

_OTHER = "https://otro-servicio.example"


@register("audience")
def generate(ctx: Context) -> list[Case]:
    if ctx.sign is None:
        return []

    now = int(time.time())
    base = dict(ctx.sample.payload)
    specs = [
        ("wrong_aud", {"aud": _OTHER, "exp": now + 3600}, "aud de otro servicio"),
        ("missing_aud", {"exp": now + 3600}, "sin aud"),
        ("wrong_iss", {"iss": _OTHER, "exp": now + 3600}, "iss incorrecto"),
    ]

    cases: list[Case] = []
    for name, claims, desc in specs:
        payload = dict(base)
        payload.pop("aud", None)
        payload.update(claims)
        token = ctx.sign({"typ": "JWT"}, payload)
        cases.append(Case(
            category="audience",
            name=f"audience/{name}",
            token=token,
            description=desc,
        ))
    return cases
