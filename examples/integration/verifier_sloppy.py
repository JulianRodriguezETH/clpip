"""Realistic but sloppy verifier, for the integration test.

Common pattern in production code: it accepts both RS256 and HS256 with the same
key and does not check exp or aud. On PyJWT 2.12.1 this pattern is vulnerable to
algorithm confusion (CVE-2026-48526); on 2.13.0+ that part is fixed. clpip runs
the same way against both versions and reports the difference.

Reads a token from stdin; exits 0 if it ACCEPTS it, 1 if it rejects it.
"""

import sys

import jwt  # the version depends on the interpreter that runs it

PUB_PEM = open("/tmp/jwtdemo_pub.pem", "rb").read()


def main() -> int:
    token = sys.stdin.read().strip()
    try:
        jwt.decode(
            token,
            PUB_PEM,
            algorithms=["RS256", "HS256"],   # mixing asymmetric + HMAC is the bug
            options={"verify_exp": False, "verify_aud": False},
        )
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main())
