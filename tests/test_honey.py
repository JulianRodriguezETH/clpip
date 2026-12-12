"""Pruebas de los honeytokens."""

from clpip import honey
from clpip.token import hmac_sign, parse


def test_mint_and_detect_roundtrip():
    key = honey.new_trap_key()
    h = honey.mint(key)
    assert honey.is_honeytoken(h.token, key) == h.id


def test_wrong_trap_key_is_not_detected():
    h = honey.mint(honey.new_trap_key())
    assert honey.is_honeytoken(h.token, honey.new_trap_key()) is None


def test_real_token_is_not_a_honeytoken():
    # Un token firmado con la clave trampa pero SIN el marcador no cuenta.
    key = honey.new_trap_key()
    token = hmac_sign({"alg": "HS256", "typ": "JWT"}, {"sub": "x"}, key.encode(), "HS256")
    assert honey.is_honeytoken(token, key) is None


def test_template_customizes_visible_claims():
    key = honey.new_trap_key()
    h = honey.mint(key, template={"role": "superuser", "iss": "https://x.example"})
    payload = parse(h.token).payload
    assert payload["role"] == "superuser"
    assert payload["iss"] == "https://x.example"
    assert payload["jti"] == h.id


def test_garbage_input_is_safe():
    assert honey.is_honeytoken("no-es-un-jwt", honey.new_trap_key()) is None
