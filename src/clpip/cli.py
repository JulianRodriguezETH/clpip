"""Interfaz de linea de comandos de clpip (esqueleto).

Comandos:
  clpip attacks                       lista las categorias de ataque disponibles
  clpip generate --sample T [...]     genera el corpus de tokens (JSON) y lo imprime
  clpip run --sample T -- CMD...      corre el corpus contra un comando verificador
  clpip http  ...                     (pendiente) corre contra un endpoint propio

El token de ejemplo (--sample) es un JWS valido tuyo: clpip copia su payload y
estructura para construir las variantes maliciosas. La clave publica (--pubkey)
hace falta para los ataques de confusion de algoritmo.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from urllib.parse import urlparse

from . import __version__
from . import attacks
from . import honey as honeymod
from .attacks.base import Context
from .report import exit_code, summarize
from .runner import run_command, run_http
from .signing import from_private_key, from_secret
from .token import parse


def _load_context(args: argparse.Namespace) -> Context:
    sample = parse(_read_arg_or_file(args.sample))
    pubkey = None
    if getattr(args, "pubkey", None):
        with open(args.pubkey, "rb") as fh:
            pubkey = fh.read()
    sign = None
    if getattr(args, "secret", None):
        sign = from_secret(args.secret.encode("utf-8"))
    elif getattr(args, "privkey", None):
        with open(args.privkey, "rb") as fh:
            sign = from_private_key(fh.read())
    return Context(sample=sample, public_key_pem=pubkey, sign=sign)


def _read_arg_or_file(value: str) -> str:
    """Permite pasar el token directo o como @ruta/al/archivo."""
    if value.startswith("@"):
        with open(value[1:], encoding="utf-8") as fh:
            return fh.read().strip()
    return value


def _categories(args: argparse.Namespace) -> list[str] | None:
    return args.only.split(",") if getattr(args, "only", None) else None


# --- comandos --------------------------------------------------------------

def cmd_attacks(args: argparse.Namespace) -> int:
    print("Categorias de ataque registradas:\n")
    for name in attacks.all_generators():
        print(f"  {name}")
    print("\n(ver src/clpip/attacks/__init__.py para las baterias pendientes)")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    ctx = _load_context(args)
    cases = attacks.generate(ctx, _categories(args))
    corpus = [
        {"name": c.name, "category": c.category, "token": c.token,
         "description": c.description, "cve": c.cve}
        for c in cases
    ]
    out = json.dumps(corpus, indent=2, ensure_ascii=False)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
        print(f"{len(cases)} casos escritos en {args.output}")
    else:
        print(out)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    ctx = _load_context(args)
    cases = attacks.generate(ctx, _categories(args))
    if not args.command:
        print("error: falta el comando verificador tras '--'", file=sys.stderr)
        return 2
    results = run_command(cases, args.command)
    print(summarize(results))
    return exit_code(results)


def cmd_honey_keygen(args: argparse.Namespace) -> int:
    print(honeymod.new_trap_key())
    return 0


def cmd_honey_mint(args: argparse.Namespace) -> int:
    template = json.loads(args.claims) if args.claims else None
    tokens = [honeymod.mint(args.trap_key, template, args.lifetime_days)
              for _ in range(args.count)]
    registry = [{"id": h.id, "token": h.token} for h in tokens]
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(registry, fh, indent=2)
        print(f"{len(tokens)} honeytokens escritos en {args.output}")
    for h in tokens:
        print(f"{h.id}  {h.token}")
    return 0


def cmd_honey_check(args: argparse.Namespace) -> int:
    token = _read_arg_or_file(args.sample)
    keys = [k.strip() for k in args.trap_key.split(",") if k.strip()]
    hit = honeymod.is_honeytoken(token, keys)
    if hit:
        print(f"ALERTA: es un honeytoken (id {hit}) — posible intrusion")
        return 1
    print("No es un honeytoken.")
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    from .mcp_server import serve
    serve()
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    from .hygiene import inspect, worst_level
    token = parse(_read_arg_or_file(args.sample))
    notes = inspect(token, max_lifetime_hours=args.max_lifetime_hours)
    if not notes:
        print("Sin observaciones de higiene.")
        return 0
    icon = {"high": "✗", "warn": "!", "info": "·"}
    for n in notes:
        print(f"  {icon[n.level]} [{n.level}] {n.code}: {n.message}")
    # sale 1 si hay algo de nivel alto, para poder usarlo en una auditoria
    return 1 if worst_level(notes) == "high" else 0


def _is_own_host(url: str) -> bool:
    """True si la URL apunta a un host claramente propio: loopback, red
    privada, o un dominio de prueba (localhost, *.local, *.example, *.test)."""
    host = (urlparse(url).hostname or "").lower()
    if host in ("localhost",) or host.endswith((".local", ".example", ".test", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def cmd_http(args: argparse.Namespace) -> int:
    if not args.url.lower().startswith(("http://", "https://")):
        print("error: --url debe empezar por http:// o https://", file=sys.stderr)
        return 2
    if not _is_own_host(args.url) and not args.i_own_this:
        print(
            "error: ese host no parece tuyo (no es loopback ni red privada).\n"
            "       Usa clpip solo contra sistemas tuyos o con permiso explicito.\n"
            "       Si es tuyo, repite el comando anadiendo --i-own-this.",
            file=sys.stderr,
        )
        return 2

    ctx = _load_context(args)
    cases = attacks.generate(ctx, _categories(args))
    reject = tuple(int(s) for s in args.reject.split(","))
    results = run_http(
        cases, args.url, header=args.header, prefix=args.prefix,
        timeout=args.timeout, reject_statuses=reject,
    )
    print(summarize(results))
    return exit_code(results)


# --- parser ----------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="clpip",
        description="Bateria de pruebas negativas para verificadores de JWT.",
    )
    p.add_argument("--version", action="version", version=f"clpip {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("attacks", help="listar categorias de ataque")
    sp.set_defaults(func=cmd_attacks)

    def add_common(sp_: argparse.ArgumentParser) -> None:
        sp_.add_argument("--sample", required=True,
                         help="JWS valido de ejemplo, o @ruta a un archivo")
        sp_.add_argument("--pubkey", help="clave publica PEM del verificador (para confusion)")
        sp_.add_argument("--secret", help="secreto HMAC del verificador (firma baterias de claims con HS*)")
        sp_.add_argument("--privkey", help="clave privada PEM para firmar tokens validos (baterias de claims)")
        sp_.add_argument("--only", help="categorias separadas por coma (ej: alg_none,timing)")

    sp = sub.add_parser("generate", help="generar el corpus de tokens")
    add_common(sp)
    sp.add_argument("-o", "--output", help="archivo de salida JSON")
    sp.set_defaults(func=cmd_generate)

    sp = sub.add_parser("run", help="correr el corpus contra un comando verificador")
    add_common(sp)
    sp.add_argument("command", nargs=argparse.REMAINDER,
                    help="tras '--', el comando que verifica un token leido de stdin")
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("http", help="correr contra un endpoint propio")
    add_common(sp)
    sp.add_argument("--url", required=True, help="endpoint que recibe el token (PROPIO)")
    sp.add_argument("--header", default="Authorization", help="cabecera donde va el token")
    sp.add_argument("--prefix", default="Bearer ", help="prefijo del valor (por defecto 'Bearer ')")
    sp.add_argument("--reject", default="401,403",
                    help="codigos que cuentan como rechazo correcto (coma)")
    sp.add_argument("--timeout", type=float, default=10.0, help="timeout por peticion (s)")
    sp.add_argument("--i-own-this", action="store_true",
                    help="confirmar que el endpoint es tuyo (para hosts no privados)")
    sp.set_defaults(func=cmd_http)

    # --- honeytokens (deteccion de intrusiones) ---
    hp = sub.add_parser("honey", help="honeytokens JWT: trampas para detectar intrusiones")
    hsub = hp.add_subparsers(dest="honeycmd", required=True)

    h = hsub.add_parser("keygen", help="generar una clave trampa (guardala como secreto)")
    h.set_defaults(func=cmd_honey_keygen)

    h = hsub.add_parser("mint", help="fabricar honeytokens para plantar")
    h.add_argument("--trap-key", required=True, help="clave trampa (de 'honey keygen')")
    h.add_argument("--count", type=int, default=1, help="cuantos generar")
    h.add_argument("--claims", help="JSON con claims visibles a personalizar (sub, role, iss...)")
    h.add_argument("--lifetime-days", type=int, default=365, help="validez del señuelo en dias")
    h.add_argument("-o", "--output", help="archivo de registro JSON (id + token)")
    h.set_defaults(func=cmd_honey_mint)

    h = hsub.add_parser("check", help="¿un token es un honeytoken nuestro? (sale 1 si lo es)")
    h.add_argument("--trap-key", required=True,
                   help="clave trampa; varias separadas por coma para rotacion")
    h.add_argument("--sample", required=True, help="token a revisar, o @ruta a un archivo")
    h.set_defaults(func=cmd_honey_check)

    # --- inspeccion de higiene del payload ---
    sp = sub.add_parser("inspect", help="revisar la higiene del payload de un token")
    sp.add_argument("--sample", required=True, help="token a revisar, o @ruta a un archivo")
    sp.add_argument("--max-lifetime-hours", type=int, default=24,
                    help="umbral de vida util antes de avisar (horas)")
    sp.set_defaults(func=cmd_inspect)

    # --- servidor MCP (para usar clpip desde una IA) ---
    sp = sub.add_parser("mcp", help="arrancar clpip como servidor MCP (stdio)")
    sp.set_defaults(func=cmd_mcp)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # argparse.REMAINDER deja un '--' inicial; lo quitamos.
    if getattr(args, "command", None) and args.command and args.command[0] == "--":
        args.command = args.command[1:]
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
