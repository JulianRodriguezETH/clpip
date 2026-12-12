"""Pruebas de humo del esqueleto."""

import base64
import json

from clpip import attacks
from clpip.attacks.base import Context
from clpip.token import parse, build


def _sample() -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(b'{"sub":"x"}').rstrip(b"=").decode()
    return f"{header}.{payload}.AAAA"


def test_parse_roundtrip():
    t = parse(_sample())
    assert t.alg == "RS256"
    assert t.payload["sub"] == "x"


def test_alg_none_generates_case_variants():
    ctx = Context(sample=parse(_sample()))
    cases = attacks.generate(ctx, ["alg_none"])
    assert cases
    algs = {parse(c.token).header["alg"] for c in cases}
    assert "none" in algs and "NONE" in algs  # cubre variantes de mayusculas


def test_alg_confusion_needs_pubkey():
    ctx = Context(sample=parse(_sample()), public_key_pem=None)
    assert attacks.generate(ctx, ["alg_confusion"]) == []


def test_claim_batteries_skip_without_signer():
    ctx = Context(sample=parse(_sample()), sign=None)
    for cat in ("timing", "audience", "claim_types"):
        assert attacks.generate(ctx, [cat]) == []


def test_claim_batteries_run_with_signer():
    ctx = Context(sample=parse(_sample()), sign=lambda h, p: build(h, p, b"sig"))
    assert attacks.generate(ctx, ["timing"])
    assert attacks.generate(ctx, ["audience"])


def test_http_own_host_guard():
    from clpip.cli import _is_own_host
    assert _is_own_host("http://127.0.0.1:8080/x")
    assert _is_own_host("http://localhost/x")
    assert _is_own_host("https://api.miapp.example/x")
    assert _is_own_host("http://10.0.0.5/x")
    assert not _is_own_host("https://api.servicio-ajeno.com/x")
