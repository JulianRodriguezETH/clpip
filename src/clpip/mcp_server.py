"""clpip MCP server (stdio, no external dependencies).

Exposes clpip's operations as MCP tools so an AI model can use them: hygiene
inspection, decoding, generating the test corpus and operating honeytokens. It
implements JSON-RPC 2.0 over stdio with newline-delimited messages, which is
MCP's stdio transport.

Start:  clpip mcp
In an MCP client, configure the `clpip` command with the `mcp` argument.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from . import attacks, honey as honeymod
from .attacks.base import Context
from .hygiene import inspect as hygiene_inspect
from .token import TokenError, parse

PROTOCOL_VERSION = "2024-11-05"

# --- definition of the exposed tools ---

TOOLS = [
    {
        "name": "clpip_inspect",
        "description": "[defensive detection] Audit a JWT payload's hygiene "
                       "(sensitive data, lifetime, aud/exp/iss, algorithm). Does not verify the signature.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string", "description": "the JWT to check"},
                "max_lifetime_hours": {"type": "integer", "default": 24},
            },
            "required": ["token"],
        },
    },
    {
        "name": "clpip_decode",
        "description": "Decode a JWT's header and payload without verifying the signature.",
        "inputSchema": {
            "type": "object",
            "properties": {"token": {"type": "string"}},
            "required": ["token"],
        },
    },
    {
        "name": "clpip_generate_corpus",
        "description": "Generate malformed tokens to test that YOUR verifier rejects "
                       "them. Returns the id, category and token of each case.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sample": {"type": "string", "description": "a valid sample JWT"},
                "pubkey_pem": {"type": "string", "description": "PEM public key (optional)"},
                "categories": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["sample"],
        },
    },
    {
        "name": "clpip_honey_mint",
        "description": "[defensive detection] Create a honeytoken (decoy JWT) signed with a trap key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "trap_key": {"type": "string"},
                "claims": {"type": "object", "description": "visible claims to customize"},
                "lifetime_days": {"type": "integer", "default": 365},
            },
            "required": ["trap_key"],
        },
    },
    {
        "name": "clpip_honey_check",
        "description": "[defensive detection] Tell whether a JWT is one of our honeytokens "
                       "(an intrusion signal). Accepts several trap keys for rotation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string"},
                "trap_key": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ]
                },
            },
            "required": ["token", "trap_key"],
        },
    },
]


# --- implementation of each tool ---

def _tool_inspect(args: dict) -> str:
    token = parse(args["token"])
    notes = hygiene_inspect(token, max_lifetime_hours=int(args.get("max_lifetime_hours", 24)))
    if not notes:
        return "No hygiene findings."
    return "\n".join(f"[{n.level}] {n.code}: {n.message}" for n in notes)


def _tool_decode(args: dict) -> str:
    token = parse(args["token"])
    return json.dumps({"header": token.header, "payload": token.payload},
                      indent=2, ensure_ascii=False)


def _tool_generate_corpus(args: dict) -> str:
    ctx = Context(
        sample=parse(args["sample"]),
        public_key_pem=args["pubkey_pem"].encode("utf-8") if args.get("pubkey_pem") else None,
    )
    cases = attacks.generate(ctx, args.get("categories"))
    data = [{"name": c.name, "category": c.category, "token": c.token,
             "description": c.description, "cve": c.cve} for c in cases]
    return json.dumps(data, indent=2, ensure_ascii=False)


def _tool_honey_mint(args: dict) -> str:
    h = honeymod.mint(args["trap_key"], args.get("claims"),
                      int(args.get("lifetime_days", 365)))
    return json.dumps({"id": h.id, "token": h.token}, indent=2)


def _tool_honey_check(args: dict) -> str:
    hit = honeymod.is_honeytoken(args["token"], args["trap_key"])
    if hit:
        return json.dumps({"honeytoken": True, "id": hit, "alert": "possible intrusion"})
    return json.dumps({"honeytoken": False})


_DISPATCH = {
    "clpip_inspect": _tool_inspect,
    "clpip_decode": _tool_decode,
    "clpip_generate_corpus": _tool_generate_corpus,
    "clpip_honey_mint": _tool_honey_mint,
    "clpip_honey_check": _tool_honey_check,
}


def call_tool(name: str, args: dict) -> dict:
    """Run a tool and return the result in MCP format."""
    fn = _DISPATCH.get(name)
    if fn is None:
        return {"content": [{"type": "text", "text": f"unknown tool: {name}"}],
                "isError": True}
    try:
        text = fn(args or {})
        return {"content": [{"type": "text", "text": text}]}
    except TokenError as exc:
        return {"content": [{"type": "text", "text": f"invalid token: {exc}"}], "isError": True}
    except Exception as exc:  # noqa: BLE001
        return {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True}


# --- JSON-RPC protocol ---

def handle(request: dict) -> dict | None:
    method = request.get("method")
    req_id = request.get("id")

    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "clpip", "version": __version__},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = request.get("params", {})
        result = call_tool(params.get("name", ""), params.get("arguments", {}))
    elif method == "ping":
        result = {}
    elif method is not None and method.startswith("notifications/"):
        return None  # notifications carry no response
    else:
        return {"jsonrpc": "2.0", "id": req_id,
                "error": {"code": -32601, "message": f"unsupported method: {method}"}}

    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def serve(stdin=sys.stdin, stdout=sys.stdout) -> None:
    """Main loop: read JSON requests line by line and respond over stdout."""
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle(request)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()


if __name__ == "__main__":
    serve()
