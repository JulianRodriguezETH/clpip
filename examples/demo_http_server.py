"""Demo HTTP server for clpip (loopback only).

Validates the Authorization: Bearer token and responds 200 if it accepts it or
401 if it rejects it. The mode is chosen with the CLPIP_DEMO_MODE environment
variable: 'safe' (default) uses correct validation; 'vulnerable' skips exp and
aud.

Usage:  python3 examples/demo_http_server.py 8099
"""

import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt  # pyjwt

PUB_PEM = open("/tmp/jwtdemo_pub.pem", "rb").read()
AUDIENCE = "api://myapp"
MODE = os.environ.get("CLPIP_DEMO_MODE", "safe")


def accepts(token: str) -> bool:
    try:
        if MODE == "vulnerable":
            jwt.decode(token, PUB_PEM, algorithms=["RS256"],
                       options={"verify_exp": False, "verify_aud": False})
        else:
            jwt.decode(token, PUB_PEM, algorithms=["RS256"],
                       audience=AUDIENCE, options={"require": ["exp"]})
        return True
    except Exception:
        return False


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        ok = accepts(token)
        self.send_response(200 if ok else 401)
        self.end_headers()
        self.wfile.write(b"ok" if ok else b"unauthorized")

    def log_message(self, *args):  # quiet
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
