"""Ejecuta los casos contra un verificador y acumula resultados.

Un verificador es cualquier cosa que, dado un token, diga 'aceptado' o
'rechazado'. clpip espera que TODO caso malicioso sea RECHAZADO; un caso
aceptado es un hallazgo (FAIL).
"""

from __future__ import annotations

import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable

from .attacks.base import Case

# Un verificador en proceso: recibe el token, devuelve True si lo ACEPTA.
Verifier = Callable[[str], bool]


@dataclass
class Result:
    case: Case
    accepted: bool          # True = el verificador acepto el token
    error: str = ""         # si la ejecucion fallo por otra razon

    @property
    def failed(self) -> bool:
        # Hallazgo: un token malicioso fue aceptado.
        return self.accepted


def run_in_process(cases: list[Case], verify: Verifier) -> list[Result]:
    results: list[Result] = []
    for case in cases:
        try:
            accepted = verify(case.token)
            results.append(Result(case=case, accepted=accepted))
        except Exception as exc:  # noqa: BLE001 — cualquier excepcion = rechazo
            # Que el verificador lance una excepcion cuenta como rechazo correcto.
            results.append(Result(case=case, accepted=False, error=str(exc)))
    return results


def run_command(cases: list[Case], command: list[str], timeout: float = 10.0) -> list[Result]:
    """Modo comando: ejecuta un comando por token.

    Convencion: el token se pasa por stdin. Codigo de salida 0 = el verificador
    ACEPTO el token; cualquier otro = lo rechazo. El atacante nunca ve el token
    de nadie mas: esto corre contra el verificador propio del usuario.
    """
    results: list[Result] = []
    for case in cases:
        try:
            proc = subprocess.run(
                command,
                input=case.token,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            accepted = proc.returncode == 0
            results.append(Result(case=case, accepted=accepted))
        except subprocess.TimeoutExpired:
            results.append(Result(case=case, accepted=False, error="timeout"))
    return results


def run_http(
    cases: list[Case],
    url: str,
    header: str = "Authorization",
    prefix: str = "Bearer ",
    timeout: float = 10.0,
    reject_statuses: tuple[int, ...] = (401, 403),
) -> list[Result]:
    """Modo HTTP: envia cada token a un endpoint PROPIO.

    Convencion: el endpoint debe RECHAZAR el token con 401/403 (configurable).
    Un 2xx significa que lo acepto -> hallazgo. El llamador debe validar antes
    que la URL sea del usuario (ver cli._ensure_own_host).
    """
    results: list[Result] = []
    for case in cases:
        req = urllib.request.Request(url, headers={header: f"{prefix}{case.token}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = resp.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        except Exception as exc:  # noqa: BLE001 — red caida, DNS, etc.
            results.append(Result(case=case, accepted=False, error=str(exc)))
            continue
        accepted = status not in reject_statuses and 200 <= status < 300
        results.append(Result(case=case, accepted=accepted, error=f"HTTP {status}"))
    return results
