"""Ejemplo: tripwire de honeytokens en una app Flask.

En cada peticion, ademas de tu verificacion normal, revisa si el token es un
honeytoken. Si lo es, registra la alerta con IP y hora y responde 403. Un
honeytoken nunca concede acceso: solo sirve de alarma.

La clave trampa se lee de la variable de entorno CLPIP_TRAP_KEY (generala con
'clpip honey keygen' y guardala como secreto; nunca la pongas en el codigo).
"""

import logging
import os

from flask import Flask, request, jsonify

from clpip.honey import is_honeytoken

app = Flask(__name__)
log = logging.getLogger("honeytokens")
TRAP_KEY = os.environ["CLPIP_TRAP_KEY"]


def _bearer() -> str:
    auth = request.headers.get("Authorization", "")
    return auth[7:] if auth.startswith("Bearer ") else ""


@app.before_request
def honeytoken_tripwire():
    token = _bearer()
    if not token:
        return None
    hit = is_honeytoken(token, TRAP_KEY)
    if hit:
        log.warning(
            "HONEYTOKEN usado id=%s ip=%s ua=%r path=%s",
            hit, request.remote_addr, request.headers.get("User-Agent", ""), request.path,
        )
        # Aqui conectarias tu alerta real: Slack, SIEM, PagerDuty...
        return jsonify({"error": "unauthorized"}), 403
    return None


@app.route("/perfil")
def perfil():
    # Tu verificacion normal (contra la clave REAL) iria aqui.
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8097)
