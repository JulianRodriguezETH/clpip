"""Base types for the attacks and the generator registry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..token import Token


@dataclass(frozen=True)
class Case:
    """A token the verifier MUST reject.

    If the verifier accepts it, that is a finding (a security flaw).
    """

    category: str          # e.g. "alg_none"
    name: str              # unique case id, e.g. "alg_none/upper_NONE"
    token: str             # the compact JWS to test
    description: str       # what it checks, in one line
    cve: str = ""          # reference CVE, if any


@dataclass
class Context:
    """What an attack needs to generate its cases.

    `sample` is a valid sample token (to copy claims and structure).
    `public_key_pem` is the verifier's public key, if known; several
    algorithm-confusion attacks need it.
    `sign` signs a (header, payload) with a valid signature; the claim batteries
    need it and skip themselves if it is not provided.
    """

    sample: Token
    public_key_pem: bytes | None = None
    sign: "Callable[[dict, dict], str] | None" = None


# Each generator takes a Context and returns its cases.
Generator = Callable[[Context], list[Case]]

_REGISTRY: dict[str, Generator] = {}


def register(category: str) -> Callable[[Generator], Generator]:
    def deco(fn: Generator) -> Generator:
        if category in _REGISTRY:
            raise ValueError(f"duplicate category: {category}")
        _REGISTRY[category] = fn
        return fn
    return deco


def all_generators() -> dict[str, Generator]:
    return dict(_REGISTRY)


def generate(ctx: Context, categories: list[str] | None = None) -> list[Case]:
    cases: list[Case] = []
    for cat, fn in _REGISTRY.items():
        if categories and cat not in categories:
            continue
        cases.extend(fn(ctx))
    return cases
