"""Pruebas del escaner de higiene y de la rotacion de honeytokens."""

import base64
import json
import time

from clpip import honey
from clpip.hygiene import inspect, worst_level
from clpip.token import parse


def _token(payload: dict, alg: str = "RS256") -> "object":
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": alg, "typ": "JWT"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return parse(f"{header}.{body}.AAAA")


def test_detects_email_and_missing_claims():
    now = int(time.time())
    notes = inspect(_token({"sub": "x", "email": "ana@correo.com", "exp": now + 3600, "iat": now}))
    codes = {n.code for n in notes}
    assert "pii_email" in codes
    assert "no_aud" in codes
    assert worst_level(notes) == "high"


def test_detects_long_lifetime():
    now = int(time.time())
    notes = inspect(_token({"aud": "api", "iat": now, "exp": now + 90 * 86400}),
                    max_lifetime_hours=24)
    assert any(n.code == "long_lifetime" for n in notes)


def test_clean_token_has_no_high():
    now = int(time.time())
    notes = inspect(_token({"sub": "x", "aud": "api", "iss": "me", "iat": now, "exp": now + 600}))
    assert worst_level(notes) in (None, "info")


def test_alg_none_is_high():
    notes = inspect(_token({"sub": "x", "aud": "a", "iss": "i", "exp": 1}, alg="none"))
    assert any(n.code == "alg_none" and n.level == "high" for n in notes)


def test_honey_key_rotation():
    old = honey.new_trap_key()
    h = honey.mint(old)
    new = honey.new_trap_key()
    # con la clave nueva sola no se detecta; con ambas (rotacion) si.
    assert honey.is_honeytoken(h.token, new) is None
    assert honey.is_honeytoken(h.token, [new, old]) == h.id
