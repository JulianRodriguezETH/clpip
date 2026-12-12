"""Pruebas del servidor MCP."""

import base64
import json

from clpip.mcp_server import TOOLS, call_tool, handle
from clpip import honey


def _sample() -> str:
    h = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(b'{"sub":"x","email":"a@b.com"}').rstrip(b"=").decode()
    return f"{h}.{p}.AAAA"


def test_initialize_and_list():
    init = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init["result"]["serverInfo"]["name"] == "clpip"
    listing = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {t["name"] for t in listing["result"]["tools"]}
    assert "clpip_inspect" in names and "clpip_honey_check" in names
    assert names == {t["name"] for t in TOOLS}


def test_notification_has_no_response():
    assert handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_inspect_tool_flags_email():
    out = call_tool("clpip_inspect", {"token": _sample()})
    assert "pii_email" in out["content"][0]["text"]


def test_honey_roundtrip_over_mcp():
    key = honey.new_trap_key()
    minted = json.loads(call_tool("clpip_honey_mint", {"trap_key": key})["content"][0]["text"])
    checked = json.loads(
        call_tool("clpip_honey_check", {"token": minted["token"], "trap_key": key})["content"][0]["text"])
    assert checked["honeytoken"] is True and checked["id"] == minted["id"]


def test_unknown_tool_is_error():
    assert call_tool("nope", {})["isError"] is True
