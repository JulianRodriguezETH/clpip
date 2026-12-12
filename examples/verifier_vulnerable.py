"""Verificador VULNERABLE a proposito (solo para el demo de clpip).

Comete varios errores clasicos a la vez. Lee un token de stdin; sale 0 si lo
ACEPTA, 1 si lo rechaza. NO usar como ejemplo de codigo correcto.
"""

import base64
import hashlib
import hmac
import json
import sys

import jwt  # pyjwt

PUB_PEM = open("/tmp/jwtdemo_pub.pem", "rb").read()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def main() -> int:
    token = sys.stdin.read().strip()
    try:
        h_b64, p_b64, s_b64 = token.split(".")
        header = json.loads(b64d(h_b64))
    except Exception:
        return 1

    alg = header.get("alg", "")

    # ERROR 1: confia en 'none' sin normalizar mayusculas.
    if alg.lower() == "none":
        return 0

    # ERROR 2: para HS*, usa la clave PUBLICA como secreto HMAC.
    if alg in ("HS256", "HS384", "HS512"):
        hash_fn = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
                   "HS512": hashlib.sha512}[alg]
        expected = hmac.new(PUB_PEM, f"{h_b64}.{p_b64}".encode(), hash_fn).digest()
        return 0 if hmac.compare_digest(expected, b64d(s_b64)) else 1

    # ERROR 3: verifica RS256 bien, pero NO comprueba exp, nbf ni aud.
    if alg == "RS256":
        try:
            jwt.decode(
                token, PUB_PEM, algorithms=["RS256"],
                options={"verify_exp": False, "verify_nbf": False, "verify_aud": False},
            )
            return 0
        except Exception:
            return 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
