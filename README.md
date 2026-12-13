<p align="center"><img src="https://raw.githubusercontent.com/JulianRodriguezETH/clpip/main/assets/pip-3d.webp" alt="Pip, the clpip mascot (3D)" width="300"></p>

# clpip

<p align="center">
  <a href="https://pypi.org/project/clpip/"><img src="https://img.shields.io/pypi/v/clpip.svg" alt="PyPI version"></a>
  <a href="https://pypi.org/project/clpip/"><img src="https://img.shields.io/pypi/pyversions/clpip.svg" alt="Python versions"></a>
  <a href="https://github.com/JulianRodriguezETH/clpip/actions/workflows/clpip.yml"><img src="https://github.com/JulianRodriguezETH/clpip/actions/workflows/clpip.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/JulianRodriguezETH/clpip/blob/main/LICENSE"><img src="https://img.shields.io/pypi/l/clpip.svg" alt="License: MIT"></a>
</p>


A **negative** test battery for JWT verifiers. You give it your public key (or
JWKS) and a valid sample token; clpip generates tokens your code **must reject**
and checks that it does. If any slips through, the process exits with code 1 and
your CI pipeline fails.

It is not a decoder or an attacker of other people's endpoints: it runs against
**your own verifier** to find bugs before they reach production. The 2026
algorithm-confusion CVEs (PyJWT, libjwt and several frameworks) are exactly the
class of flaw it catches.

clpip has two sides: the **test battery** (below), used in CI, and the
**honeytokens** (see *Honeytokens*), a detection layer that runs every day in
production.

> Status: **working**. Interface and engine complete, all ten batteries and
> the three modes (corpus, command, HTTP) operational.

## Install

```bash
pip install -e .
```

## Usage

```bash
# List the available batteries
clpip attacks

# Generate the corpus (works for any language)
clpip generate --sample @token.txt --pubkey public.pem -o corpus.json

# Run against your verifier: a command that reads the token from stdin
# and exits 0 if it ACCEPTS it, non-zero if it rejects it
clpip run --sample @token.txt --pubkey public.pem --privkey private.pem -- python3 my_verifier.py
```

`--sample` accepts the token directly or as `@file`. `--pubkey` is needed for the
algorithm-confusion battery. The claim batteries (`timing`, `audience`,
`claim_types`, `crit`) need to **sign** valid tokens: give them your issuer's `--privkey`
(RS256) or `--secret` (HS256); without it, those batteries skip themselves.
`--only timing,audience` limits which batteries run.

## Modes

| Mode | Command | What for |
|------|---------|----------|
| Corpus | `generate` | Export tokens to JSON; use them as fixtures in any test |
| Command | `run -- CMD` | Run your verifier per token (exit code = verdict) |
| HTTP | `http --url` | Fire against **your own** endpoint; a 401/403 is correct, a 2xx is a finding |

### HTTP mode

```bash
clpip http --sample @token.txt --pubkey public.pem --privkey private.pem \
           --url http://127.0.0.1:8080/profile
```

For safety, `http` only accepts hosts that are yours (loopback or private
network) or test domains (`*.example`, `*.test`, `*.local`). For any other host
it requires `--i-own-this` as confirmation that the endpoint is yours. Set the
header with `--header`, the prefix with `--prefix` (default `Bearer `) and the
valid rejection codes with `--reject` (default `401,403`).

> Use it only against systems you own or have explicit written permission for.

## Batteries

| Category | What it tests | Signer |
|----------|---------------|:-:|
| `alg_none` | `none` in case variants, empty or garbage signature | — |
| `alg_confusion` | RS public key used as HMAC secret (several encodings) | — |
| `empty_key` | HMAC signed with a zero-length key | — |
| `unknown_alg` | invented or malformed `alg` values | — |
| `claim_types` | `exp`/`nbf` with wrong JSON type (CVE-2026-25537) | yes |
| `timing` | expired, future `nbf`, missing `exp`, future `iat` | yes |
| `audience` | `aud`/`iss` missing or from another service | yes |
| `header_inject` | `kid` with paths/SQL, attacker key in `jwk`/`jku`/`x5u` | — |
| `sig_tamper` | valid signature bit-flipped, truncated, zeroed or stripped | — |
| `crit` | `crit` header the verifier must reject: unknown, empty, standard, `b64` | yes |

## CI example (GitHub Actions)

```yaml
- run: pip install -e .
- run: clpip run --sample @token.txt --pubkey public.pem -- python3 my_verifier.py
```

## Honeytokens (daily detection)

The battery is prevention in CI. Honeytokens are **detection in production**:
decoy tokens that look like a valuable credential, signed with a separate **trap
key**, that you plant where an attacker would snoop (repos, logs, `.env`,
`localStorage`). No legitimate user ever has one, so if someone presents one to
your API, it is a sign of intrusion.

A honeytoken **never grants access**: it does not validate against your real key.
It is only an alarm, telling you someone found and used something they shouldn't
have.

```bash
# 1. Generate a trap key and store it as a secret (never in the code)
clpip honey keygen                    # -> 1440ddf5...  (CLPIP_TRAP_KEY)

# 2. Mint decoys and plant them (old repos, logs, a fake .env...)
clpip honey mint --trap-key "$CLPIP_TRAP_KEY" --count 3 \
  --claims '{"role":"admin","sub":"backup-svc"}' -o honeytokens.json

# 3. In production, check each incoming token (exits 1 if it is a decoy)
clpip honey check --trap-key "$CLPIP_TRAP_KEY" --sample @received_token.txt
```

To integrate it into an app, call `is_honeytoken(token, trap_key)` on every
request and fire your alert if it returns an id. There is a Flask example in
`examples/honey_middleware.py` (it needs `flask`, which is not a clpip
dependency).

`check` accepts several comma-separated keys to **rotate** the trap key without
blinding the decoys planted with the previous one: `--trap-key "$NEW,$OLD"`.

## Hygiene inspection

Audits the content of a real token (from your logs, for example). It does not
verify the signature: it decodes and checks for bad practices that cause
incidents.

```bash
clpip inspect --sample @token.txt --max-lifetime-hours 24
```

It warns about: `alg=none`, missing `exp`/`aud`/`iss`, excessive lifetime, emails
or long numbers (national id, phone, account) and claims with sensitive names
(`password`, `card`...). It exits with code 1 if anything is **high** severity,
so you can use it in an automated audit.

## MCP server (use clpip from an AI)

clpip can run as an MCP server so an AI model can use its operations directly:

```bash
clpip mcp        # starts the server over stdio
```

JWT MCP servers already exist for decoding (jwt-forge-mcp, jwt-ai-mcp…) and for
attacking or auditing (jwt-hack, JWT Auditor). What none of them expose, and what
is clpip's own value as an MCP, is **defensive detection**:

- `clpip_inspect` — audits the payload's hygiene (personal data, lifetime, `aud`/`exp`).
- `clpip_honey_check` — is this token one of our honeytokens? (intrusion signal).
- `clpip_honey_mint` — mints decoy honeytokens.

And also, what it shares with the others: `clpip_decode` and
`clpip_generate_corpus`. It needs no extra dependencies: JSON-RPC over stdio.

To connect it in an MCP client (`mcp.json`-style format):

```json
{
  "mcpServers": {
    "clpip": { "command": "clpip", "args": ["mcp"] }
  }
}
```

## Add a battery

1. Create `src/clpip/attacks/my_attack.py` with a function decorated with
   `@register("my_attack")` that takes a `Context` and returns a list of `Case`.
2. Import it in `src/clpip/attacks/__init__.py`.

## Publish

```bash
pip install build twine
python -m build                 # produces dist/*.whl and dist/*.tar.gz
twine upload dist/*             # uploads to PyPI (needs an account and token)
```

The package ships with the **MIT** license by default, on the idea that a
security tool earns trust by being open. The name `clpip` is free on PyPI.

## Notice

Use it only against systems you own or have explicit permission for.
