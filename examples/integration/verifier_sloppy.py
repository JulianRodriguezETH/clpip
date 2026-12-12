"""Verificador realista pero descuidado, para la prueba de integracion.

Patron comun en codigo de produccion: acepta tanto RS256 como HS256 con la misma
clave y no comprueba exp ni aud. Sobre PyJWT 2.12.1 este patron es vulnerable a
la confusion de algoritmo (CVE-2026-48526); sobre 2.13.0+ esa parte esta
corregida. clpip corre igual contra ambas versiones y reporta la diferencia.

Lee un token de stdin; sale 0 si lo ACEPTA, 1 si lo rechaza.
"""

import sys

import jwt  # la version depende del interprete que lo ejecute

PUB_PEM = open("/tmp/jwtdemo_pub.pem", "rb").read()


def main() -> int:
    token = sys.stdin.read().strip()
    try:
        jwt.decode(
            token,
            PUB_PEM,
            algorithms=["RS256", "HS256"],   # mezclar asimetrico + HMAC es el error
            options={"verify_exp": False, "verify_aud": False},
        )
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main())
