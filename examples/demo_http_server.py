"""Servidor HTTP de demo para clpip (solo loopback).

Valida el token del header Authorization: Bearer y responde 200 si lo acepta o
401 si lo rechaza. El modo se elige con la variable de entorno CLPIP_DEMO_MODE:
'safe' (por defecto) usa la validacion correcta; 'vulnerable' omite exp y aud.

Uso:  python3 examples/demo_http_server.py 8099
"""

import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt  # pyjwt

PUB_PEM = open("/tmp/jwtdemo_pub.pem", "rb").read()
AUDIENCIA = "api://miapp"
MODE = os.environ.get("CLPIP_DEMO_MODE", "safe")


def accepts(token: str) -> bool:
    try:
        if MODE == "vulnerable":
            jwt.decode(token, PUB_PEM, algorithms=["RS256"],
                       options={"verify_exp": False, "verify_aud": False})
        else:
            jwt.decode(token, PUB_PEM, algorithms=["RS256"],
                       audience=AUDIENCIA, options={"require": ["exp"]})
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

    def log_message(self, *args):  # silencio
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
