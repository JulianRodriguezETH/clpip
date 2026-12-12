"""Ataque: valores de 'alg' desconocidos o malformados.

Un verificador debe aceptar solo los algoritmos que espera y rechazar cualquier
otro valor. Se prueban variantes inventadas, con espacios y con mayusculas
cambiadas, cada una con una firma basura. No necesita secreto ni clave.
"""

from __future__ import annotations

from ..token import encode_segment
from .base import Case, Context, register

_FAKES = ["HS1", "none256", "RS256 ", "ES256K", "XX", "HMAC-SHA256", "rs256", ""]


@register("unknown_alg")
def generate(ctx: Context) -> list[Case]:
    cases: list[Case] = []
    payload_b64 = ctx.sample.payload_b64
    for alg in _FAKES:
        header = dict(ctx.sample.header)
        header["alg"] = alg
        token = f"{encode_segment(header)}.{payload_b64}.ZGVhZGJlZWY"
        label = alg.strip() or "blank"
        cases.append(Case(
            category="unknown_alg",
            name=f"unknown_alg/{label}",
            token=token,
            description=f"alg desconocido: {alg!r}",
        ))
    return cases
