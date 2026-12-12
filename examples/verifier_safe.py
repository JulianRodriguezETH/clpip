"""CORRECT verifier (for the clpip demo only).

Pins RS256 and the public key, requires exp and checks the expected audience.
Reads a token from stdin; exits 0 if it accepts it, 1 if it rejects it.
"""

import sys

import jwt  # pyjwt

PUB_PEM = open("/tmp/jwtdemo_pub.pem", "rb").read()
AUDIENCE = "api://myapp"


def main() -> int:
    token = sys.stdin.read().strip()
    try:
        jwt.decode(
            token,
            PUB_PEM,
            algorithms=["RS256"],          # PINNED algorithm, not taken from the header
            audience=AUDIENCE,             # aud must match
            options={"require": ["exp"]},  # exp required
        )
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main())
