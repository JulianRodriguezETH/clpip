"""Escaner de higiene de payload.

No ataca ni verifica firma: decodifica un JWT y revisa SU CONTENIDO en busca de
malas practicas que causan incidentes reales — datos personales en el payload,
vida util excesiva, falta de aud/exp, algoritmos debiles. Pensado para auditar a
diario los tokens que aparecen en tus logs.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from .token import Token

# info < warn < high
_ORDER = {"info": 0, "warn": 1, "high": 2}

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_LONG_DIGITS = re.compile(r"\b\d{7,}\b")  # posible cedula, telefono, numero de cuenta
_SENSITIVE_KEYS = re.compile(
    r"(pass|password|clave|secret|ssn|cedula|card|tarjeta|cvv|pin|token|private)",
    re.IGNORECASE,
)
_WEAK_ALGS = {"HS256"}  # debil solo si el secreto es flojo; se marca como info
# Claims numericos estandar: son marcas de tiempo, no datos personales.
_TIME_CLAIMS = {"exp", "nbf", "iat"}


@dataclass(frozen=True)
class Note:
    level: str   # info | warn | high
    code: str
    message: str


def _walk_strings(value, path=""):
    """Recorre el payload y produce (ruta, texto) por cada valor escalar."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk_strings(v, f"{path}.{k}" if path else k)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _walk_strings(v, f"{path}[{i}]")
    else:
        yield path, str(value)


def inspect(token: Token, max_lifetime_hours: int = 24, now: int | None = None) -> list[Note]:
    now = now or int(time.time())
    notes: list[Note] = []
    header, payload = token.header, token.payload

    # --- algoritmo ---
    alg = token.alg
    if alg.lower() == "none":
        notes.append(Note("high", "alg_none", "el token declara alg='none' (sin firma)"))
    elif alg in _WEAK_ALGS:
        notes.append(Note("info", "alg_symmetric",
                          f"{alg} es simetrico: su seguridad depende de un secreto fuerte"))

    # --- claims temporales ---
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        notes.append(Note("warn", "no_exp", "sin exp: el token no caduca"))
    elif isinstance(exp, (int, float)) and isinstance(iat, (int, float)):
        horas = (exp - iat) / 3600
        if horas > max_lifetime_hours:
            notes.append(Note("warn", "long_lifetime",
                              f"vida util de {horas:.0f}h (umbral {max_lifetime_hours}h)"))

    # --- destinatario / emisor ---
    if "aud" not in payload:
        notes.append(Note("warn", "no_aud", "sin aud: el token no esta atado a un destinatario"))
    if "iss" not in payload:
        notes.append(Note("info", "no_iss", "sin iss: no se identifica al emisor"))

    # --- datos sensibles en el payload (cualquiera puede decodificarlo) ---
    for path, text in _walk_strings(payload):
        leaf = path.split(".")[-1].split("[")[0]
        if _SENSITIVE_KEYS.search(path):
            notes.append(Note("high", "sensitive_key",
                              f"claim '{path}' sugiere dato sensible en el payload"))
        if _EMAIL.search(text):
            notes.append(Note("high", "pii_email", f"correo en '{path}'"))
        elif leaf not in _TIME_CLAIMS and _LONG_DIGITS.search(text):
            notes.append(Note("warn", "pii_digits",
                              f"numero largo en '{path}' (posible id, telefono o cuenta)"))

    notes.sort(key=lambda n: _ORDER[n.level], reverse=True)
    return notes


def worst_level(notes: list[Note]) -> str | None:
    if not notes:
        return None
    return max(notes, key=lambda n: _ORDER[n.level]).level
