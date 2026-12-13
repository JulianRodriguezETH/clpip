"""clpip command-line interface.

Commands:
  clpip attacks                       list the available attack categories
  clpip generate --sample T [...]     generate the token corpus (JSON) and print it
  clpip run --sample T -- CMD...      run the corpus against a verifier command
  clpip http  ...                     run against your own endpoint

The sample token (--sample) is a valid JWS of yours: clpip copies its payload and
structure to build the malicious variants. The public key (--pubkey) is needed
for the algorithm-confusion attacks.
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
    """Allow passing the token directly or as @path/to/file."""
    if value.startswith("@"):
        with open(value[1:], encoding="utf-8") as fh:
            return fh.read().strip()
    return value


def _categories(args: argparse.Namespace) -> list[str] | None:
    return args.only.split(",") if getattr(args, "only", None) else None


# --- commands --------------------------------------------------------------

def cmd_attacks(args: argparse.Namespace) -> int:
    print("Registered attack categories:\n")
    for name in attacks.all_generators():
        print(f"  {name}")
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
        print(f"{len(cases)} cases written to {args.output}")
    else:
        print(out)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    ctx = _load_context(args)
    cases = attacks.generate(ctx, _categories(args))
    if not args.command:
        print("error: missing verifier command after '--'", file=sys.stderr)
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
        print(f"{len(tokens)} honeytokens written to {args.output}")
    for h in tokens:
        print(f"{h.id}  {h.token}")
    return 0


def cmd_honey_check(args: argparse.Namespace) -> int:
    token = _read_arg_or_file(args.sample)
    keys = [k.strip() for k in args.trap_key.split(",") if k.strip()]
    hit = honeymod.is_honeytoken(token, keys)
    if hit:
        print(f"ALERT: this is a honeytoken (id {hit}) - possible intrusion")
        return 1
    print("Not a honeytoken.")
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
        print("No hygiene findings.")
        return 0
    icon = {"high": "x", "warn": "!", "info": "."}
    for n in notes:
        print(f"  {icon[n.level]} [{n.level}] {n.code}: {n.message}")
    # exit 1 if anything is high severity, so it can be used in an audit
    return 1 if worst_level(notes) == "high" else 0


def _is_own_host(url: str) -> bool:
    """True if the URL points to a clearly owned host: loopback, private
    network, or a test domain (localhost, *.local, *.example, *.test)."""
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
        print("error: --url must start with http:// or https://", file=sys.stderr)
        return 2
    if not _is_own_host(args.url) and not args.i_own_this:
        print(
            "error: that host does not look like yours (not loopback or private).\n"
            "       Use clpip only against systems you own or have permission for.\n"
            "       If it is yours, repeat the command adding --i-own-this.",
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
        description="Negative test battery for JWT verifiers.",
    )
    p.add_argument("--version", action="version", version=f"clpip {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("attacks", help="list the attack categories")
    sp.set_defaults(func=cmd_attacks)

    def add_common(sp_: argparse.ArgumentParser) -> None:
        sp_.add_argument("--sample", required=True,
                         help="a valid sample JWS, or @path to a file")
        sp_.add_argument("--pubkey", help="the verifier's PEM public key (for confusion)")
        sp_.add_argument("--secret", help="the verifier's HMAC secret (signs HS* claim batteries)")
        sp_.add_argument("--privkey", help="PEM private key to sign valid tokens (claim batteries)")
        sp_.add_argument("--only", help="comma-separated categories (e.g. alg_none,timing)")

    sp = sub.add_parser("generate", help="generate the token corpus")
    add_common(sp)
    sp.add_argument("-o", "--output", help="JSON output file")
    sp.set_defaults(func=cmd_generate)

    sp = sub.add_parser("run", help="run the corpus against a verifier command")
    add_common(sp)
    sp.add_argument("command", nargs=argparse.REMAINDER,
                    help="after '--', the command that verifies a token read from stdin")
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("http", help="run against your own endpoint")
    add_common(sp)
    sp.add_argument("--url", required=True, help="endpoint that receives the token (YOUR OWN)")
    sp.add_argument("--header", default="Authorization", help="header the token goes in")
    sp.add_argument("--prefix", default="Bearer ", help="value prefix (default 'Bearer ')")
    sp.add_argument("--reject", default="401,403",
                    help="status codes that count as a correct rejection (comma)")
    sp.add_argument("--timeout", type=float, default=10.0, help="timeout per request (s)")
    sp.add_argument("--i-own-this", action="store_true",
                    help="confirm the endpoint is yours (for non-private hosts)")
    sp.set_defaults(func=cmd_http)

    # --- honeytokens (intrusion detection) ---
    hp = sub.add_parser("honey", help="JWT honeytokens: traps to detect intrusions")
    hsub = hp.add_subparsers(dest="honeycmd", required=True)

    h = hsub.add_parser("keygen", help="generate a trap key (store it as a secret)")
    h.set_defaults(func=cmd_honey_keygen)

    h = hsub.add_parser("mint", help="mint honeytokens to plant")
    h.add_argument("--trap-key", required=True, help="trap key (from 'honey keygen')")
    h.add_argument("--count", type=int, default=1, help="how many to generate")
    h.add_argument("--claims", help="JSON of visible claims to customize (sub, role, iss...)")
    h.add_argument("--lifetime-days", type=int, default=365, help="decoy validity in days")
    h.add_argument("-o", "--output", help="JSON registry file (id + token)")
    h.set_defaults(func=cmd_honey_mint)

    h = hsub.add_parser("check", help="is a token one of our honeytokens? (exits 1 if so)")
    h.add_argument("--trap-key", required=True,
                   help="trap key; several comma-separated for rotation")
    h.add_argument("--sample", required=True, help="token to check, or @path to a file")
    h.set_defaults(func=cmd_honey_check)

    # --- payload hygiene inspection ---
    sp = sub.add_parser("inspect", help="inspect a token's payload hygiene")
    sp.add_argument("--sample", required=True, help="token to check, or @path to a file")
    sp.add_argument("--max-lifetime-hours", type=int, default=24,
                    help="lifetime threshold before warning (hours)")
    sp.set_defaults(func=cmd_inspect)

    # --- MCP server (to use clpip from an AI) ---
    sp = sub.add_parser("mcp", help="start clpip as an MCP server (stdio)")
    sp.set_defaults(func=cmd_mcp)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # argparse.REMAINDER leaves a leading '--'; drop it.
    if getattr(args, "command", None) and args.command and args.command[0] == "--":
        args.command = args.command[1:]
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
