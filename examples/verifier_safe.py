"""Verificador CORRECTO (solo para el demo de clpip).

Fija RS256 y la clave publica, exige exp y comprueba la audiencia esperada.
Lee un token de stdin; sale 0 si lo acepta, 1 si lo rechaza.
"""

import sys

import jwt  # pyjwt

PUB_PEM = open("/tmp/jwtdemo_pub.pem", "rb").read()
AUDIENCIA = "api://miapp"


def main() -> int:
    token = sys.stdin.read().strip()
    try:
        jwt.decode(
            token,
            PUB_PEM,
            algorithms=["RS256"],          # algoritmo FIJADO, no tomado del header
            audience=AUDIENCIA,            # debe coincidir el aud
            options={"require": ["exp"]},  # exp obligatorio
        )
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main())
