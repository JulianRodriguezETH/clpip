"""Payload hygiene scanner.

It does not attack or verify the signature: it decodes a JWT and inspects its
CONTENT for bad practices that cause real incidents - personal data in the
payload, excessive lifetime, missing aud/exp, weak algorithms. Meant for a daily
audit of the tokens that show up in your logs.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from .token import Token

# info < warn < high
_ORDER = {"info": 0, "warn": 1, "high": 2}

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_LONG_DIGITS = re.compile(r"\b\d{7,}\b")  # possible national id, phone, account number
_SENSITIVE_KEYS = re.compile(
    r"(pass|password|secret|ssn|card|cvv|pin|token|private|api_?key)",
    re.IGNORECASE,
)
_WEAK_ALGS = {"HS256"}  # weak only if the secret is weak; reported as info
# Standard numeric claims: these are timestamps, not personal data.
_TIME_CLAIMS = {"exp", "nbf", "iat"}


@dataclass(frozen=True)
class Note:
    level: str   # info | warn | high
    code: str
    message: str


def _walk_strings(value, path=""):
    """Walk the payload and yield (path, text) for each scalar value."""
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

    # --- algorithm ---
    alg = token.alg
    if alg.lower() == "none":
        notes.append(Note("high", "alg_none", "the token declares alg='none' (unsigned)"))
    elif alg in _WEAK_ALGS:
        notes.append(Note("info", "alg_symmetric",
                          f"{alg} is symmetric: its security depends on a strong secret"))

    # --- time claims ---
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        notes.append(Note("warn", "no_exp", "no exp: the token never expires"))
    elif isinstance(exp, (int, float)) and isinstance(iat, (int, float)):
        hours = (exp - iat) / 3600
        if hours > max_lifetime_hours:
            notes.append(Note("warn", "long_lifetime",
                              f"lifetime of {hours:.0f}h (threshold {max_lifetime_hours}h)"))

    # --- audience / issuer ---
    if "aud" not in payload:
        notes.append(Note("warn", "no_aud", "no aud: the token is not bound to an audience"))
    if "iss" not in payload:
        notes.append(Note("info", "no_iss", "no iss: the issuer is not identified"))

    # --- sensitive data in the payload (anyone can decode it) ---
    for path, text in _walk_strings(payload):
        leaf = path.split(".")[-1].split("[")[0]
        if _SENSITIVE_KEYS.search(path):
            notes.append(Note("high", "sensitive_key",
                              f"claim '{path}' suggests sensitive data in the payload"))
        if _EMAIL.search(text):
            notes.append(Note("high", "pii_email", f"email in '{path}'"))
        elif leaf not in _TIME_CLAIMS and _LONG_DIGITS.search(text):
            notes.append(Note("warn", "pii_digits",
                              f"long number in '{path}' (possible id, phone or account)"))

    notes.sort(key=lambda n: _ORDER[n.level], reverse=True)
    return notes


def worst_level(notes: list[Note]) -> str | None:
    if not notes:
        return None
    return max(notes, key=lambda n: _ORDER[n.level]).level
