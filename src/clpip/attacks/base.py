"""Tipos base para los ataques y el registro de generadores."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..token import Token


@dataclass(frozen=True)
class Case:
    """Un token que el verificador DEBE rechazar.

    Si el verificador lo acepta, es un hallazgo (fallo de seguridad).
    """

    category: str          # p.ej. "alg_none"
    name: str              # identificador unico del caso, p.ej. "alg_none/upper_NONE"
    token: str             # el JWS compacto a probar
    description: str       # que comprueba, en una linea
    cve: str = ""          # CVE de referencia, si aplica


@dataclass
class Context:
    """Lo que un ataque necesita para generar sus casos.

    `sample` es un token valido de ejemplo (para copiar claims y estructura).
    `public_key_pem` es la clave publica del verificador, si se conoce; varios
    ataques de confusion de algoritmo la necesitan.
    `sign` firma un (header, payload) con firma valida; las baterias de claims
    lo necesitan y se omiten si no se aporta.
    """

    sample: Token
    public_key_pem: bytes | None = None
    sign: "Callable[[dict, dict], str] | None" = None


# Cada generador recibe un Context y devuelve sus casos.
Generator = Callable[[Context], list[Case]]

_REGISTRY: dict[str, Generator] = {}


def register(category: str) -> Callable[[Generator], Generator]:
    def deco(fn: Generator) -> Generator:
        if category in _REGISTRY:
            raise ValueError(f"categoria duplicada: {category}")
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
