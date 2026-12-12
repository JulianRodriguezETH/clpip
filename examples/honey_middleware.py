"""Example: honeytoken tripwire in a Flask app.

On every request, in addition to your normal verification, check whether the
token is a honeytoken. If it is, log the alert with IP and time and respond 403.
A honeytoken never grants access: it is only an alarm.

The trap key is read from the CLPIP_TRAP_KEY environment variable (generate it
with 'clpip honey keygen' and store it as a secret; never put it in the code).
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
            "HONEYTOKEN used id=%s ip=%s ua=%r path=%s",
            hit, request.remote_addr, request.headers.get("User-Agent", ""), request.path,
        )
        # Wire your real alert here: Slack, SIEM, PagerDuty...
        return jsonify({"error": "unauthorized"}), 403
    return None


@app.route("/profile")
def profile():
    # Your normal verification (against the REAL key) would go here.
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8097)
