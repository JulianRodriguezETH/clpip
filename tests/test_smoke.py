"""Smoke tests for the skeleton."""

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
    assert "none" in algs and "NONE" in algs  # covers case variants


def test_alg_confusion_needs_pubkey():
    ctx = Context(sample=parse(_sample()), public_key_pem=None)
    assert attacks.generate(ctx, ["alg_confusion"]) == []


def test_claim_batteries_skip_without_signer():
    ctx = Context(sample=parse(_sample()), sign=None)
    for cat in ("timing", "audience", "claim_types", "crit"):
        assert attacks.generate(ctx, [cat]) == []


def test_claim_batteries_run_with_signer():
    ctx = Context(sample=parse(_sample()), sign=lambda h, p: build(h, p, b"sig"))
    assert attacks.generate(ctx, ["timing"])
    assert attacks.generate(ctx, ["audience"])
    assert attacks.generate(ctx, ["crit"])


def test_sig_tamper_runs_without_signer():
    ctx = Context(sample=parse(_sample()))
    cases = attacks.generate(ctx, ["sig_tamper"])
    assert cases  # works with just a sample token, no signer needed
    names = {c.name for c in cases}
    assert "sig_tamper/stripped" in names
    prefix = _sample().rsplit(".", 1)[0]
    # every case keeps the header/payload and only touches the signature segment
    for c in cases:
        assert c.token.rsplit(".", 1)[0] == prefix
    # the stripped case drops the signature; the bit flip changes it
    by_name = {c.name: c.token for c in cases}
    assert by_name["sig_tamper/stripped"] == prefix + "."
    assert by_name["sig_tamper/flipped_bit"] != _sample()


def test_http_own_host_guard():
    from clpip.cli import _is_own_host
    assert _is_own_host("http://127.0.0.1:8080/x")
    assert _is_own_host("http://localhost/x")
    assert _is_own_host("https://api.myapp.example/x")
    assert _is_own_host("http://10.0.0.5/x")
    assert not _is_own_host("https://api.foreign-service.com/x")
