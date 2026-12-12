"""Runs the cases against a verifier and collects results.

A verifier is anything that, given a token, says 'accepted' or 'rejected'. clpip
expects EVERY malicious case to be REJECTED; an accepted case is a finding
(FAIL).
"""

from __future__ import annotations

import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable

from .attacks.base import Case

# An in-process verifier: receives the token, returns True if it ACCEPTS it.
Verifier = Callable[[str], bool]


@dataclass
class Result:
    case: Case
    accepted: bool          # True = the verifier accepted the token
    error: str = ""         # if the run failed for another reason

    @property
    def failed(self) -> bool:
        # Finding: a malicious token was accepted.
        return self.accepted


def run_in_process(cases: list[Case], verify: Verifier) -> list[Result]:
    results: list[Result] = []
    for case in cases:
        try:
            accepted = verify(case.token)
            results.append(Result(case=case, accepted=accepted))
        except Exception as exc:  # noqa: BLE001 - any exception = rejection
            # The verifier raising an exception counts as a correct rejection.
            results.append(Result(case=case, accepted=False, error=str(exc)))
    return results


def run_command(cases: list[Case], command: list[str], timeout: float = 10.0) -> list[Result]:
    """Command mode: run a command per token.

    Convention: the token is passed on stdin. Exit code 0 = the verifier ACCEPTED
    the token; anything else = it rejected it. The attacker never sees anyone
    else's token: this runs against the user's own verifier.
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
    """HTTP mode: send each token to YOUR OWN endpoint.

    Convention: the endpoint must REJECT the token with 401/403 (configurable).
    A 2xx means it accepted it -> a finding. The caller must first validate that
    the URL is the user's (see cli._is_own_host).
    """
    results: list[Result] = []
    for case in cases:
        req = urllib.request.Request(url, headers={header: f"{prefix}{case.token}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = resp.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        except Exception as exc:  # noqa: BLE001 - network down, DNS, etc.
            results.append(Result(case=case, accepted=False, error=str(exc)))
            continue
        accepted = status not in reject_statuses and 200 <= status < 300
        results.append(Result(case=case, accepted=accepted, error=f"HTTP {status}"))
    return results
