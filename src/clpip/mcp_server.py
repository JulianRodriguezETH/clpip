"""Servidor MCP de clpip (stdio, sin dependencias externas).

Expone las operaciones de clpip como herramientas MCP para que un modelo de IA
las use: inspeccionar higiene, decodificar, generar el corpus de prueba y operar
honeytokens. Implementa JSON-RPC 2.0 por stdio con mensajes delimitados por
saltos de linea, que es el transporte stdio de MCP.

Arranque:  clpip mcp
En un cliente MCP, configura el comando `clpip` con el argumento `mcp`.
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

# --- definicion de las herramientas expuestas ---

TOOLS = [
    {
        "name": "clpip_inspect",
        "description": "[deteccion defensiva] Audita la higiene del payload de un JWT "
                       "(datos sensibles, vida util, aud/exp/iss, algoritmo). No verifica la firma.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string", "description": "el JWT a revisar"},
                "max_lifetime_hours": {"type": "integer", "default": 24},
            },
            "required": ["token"],
        },
    },
    {
        "name": "clpip_decode",
        "description": "Decodifica header y payload de un JWT sin verificar la firma.",
        "inputSchema": {
            "type": "object",
            "properties": {"token": {"type": "string"}},
            "required": ["token"],
        },
    },
    {
        "name": "clpip_generate_corpus",
        "description": "Genera tokens malformados para probar que TU verificador los "
                       "rechaza. Devuelve id, categoria y token de cada caso.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sample": {"type": "string", "description": "JWT valido de ejemplo"},
                "pubkey_pem": {"type": "string", "description": "clave publica PEM (opcional)"},
                "categories": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["sample"],
        },
    },
    {
        "name": "clpip_honey_mint",
        "description": "[deteccion defensiva] Crea un honeytoken (JWT señuelo) firmado con una clave trampa.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "trap_key": {"type": "string"},
                "claims": {"type": "object", "description": "claims visibles a personalizar"},
                "lifetime_days": {"type": "integer", "default": 365},
            },
            "required": ["trap_key"],
        },
    },
    {
        "name": "clpip_honey_check",
        "description": "[deteccion defensiva] Dice si un JWT es un honeytoken nuestro "
                       "(señal de intrusion). Acepta varias claves trampa para rotacion.",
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


# --- implementacion de cada herramienta ---

def _tool_inspect(args: dict) -> str:
    token = parse(args["token"])
    notes = hygiene_inspect(token, max_lifetime_hours=int(args.get("max_lifetime_hours", 24)))
    if not notes:
        return "Sin observaciones de higiene."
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
        return json.dumps({"honeytoken": True, "id": hit, "alert": "posible intrusion"})
    return json.dumps({"honeytoken": False})


_DISPATCH = {
    "clpip_inspect": _tool_inspect,
    "clpip_decode": _tool_decode,
    "clpip_generate_corpus": _tool_generate_corpus,
    "clpip_honey_mint": _tool_honey_mint,
    "clpip_honey_check": _tool_honey_check,
}


def call_tool(name: str, args: dict) -> dict:
    """Ejecuta una herramienta y devuelve el resultado en formato MCP."""
    fn = _DISPATCH.get(name)
    if fn is None:
        return {"content": [{"type": "text", "text": f"herramienta desconocida: {name}"}],
                "isError": True}
    try:
        text = fn(args or {})
        return {"content": [{"type": "text", "text": text}]}
    except TokenError as exc:
        return {"content": [{"type": "text", "text": f"token invalido: {exc}"}], "isError": True}
    except Exception as exc:  # noqa: BLE001
        return {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True}


# --- protocolo JSON-RPC ---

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
        return None  # las notificaciones no llevan respuesta
    else:
        return {"jsonrpc": "2.0", "id": req_id,
                "error": {"code": -32601, "message": f"metodo no soportado: {method}"}}

    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def serve(stdin=sys.stdin, stdout=sys.stdout) -> None:
    """Bucle principal: lee peticiones JSON por linea y responde por stdout."""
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
