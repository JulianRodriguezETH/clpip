"""Lectura y construcción de JWS a mano, para pruebas negativas.

clpip no usa una librería de JWT para *construir* porque una librería correcta
se niega a emitir tokens malformados — y este banco de pruebas necesita
precisamente esos casos para verificar que TU verificador los rechaza.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from dataclasses import dataclass

HMAC_HASHES = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


class TokenError(ValueError):
    """El texto recibido no es un JWS que clpip pueda leer."""


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except (binascii.Error, ValueError) as exc:
        raise TokenError(f"segmento base64url invalido: {exc}") from exc


def encode_segment(obj: dict) -> str:
    """Serializa un objeto JSON de forma compacta y lo codifica en base64url."""
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    return b64url_encode(raw.encode("utf-8"))


@dataclass(frozen=True)
class Token:
    """Un JWS compacto ya decodificado.

    Guarda tambien los segmentos originales en base64url para reutilizarlos
    tal cual: asi cada ataque cambia solo lo que quiere cambiar.
    """

    header: dict
    payload: dict
    signature: bytes
    header_b64: str
    payload_b64: str
    signature_b64: str

    @property
    def alg(self) -> str:
        return str(self.header.get("alg", ""))

    @property
    def compact(self) -> str:
        return f"{self.header_b64}.{self.payload_b64}.{self.signature_b64}"


def parse(text: str) -> Token:
    """Lee un JWS compacto. No valida la firma: solo lo descompone."""
    text = text.strip()
    parts = text.split(".")
    if len(parts) == 5:
        raise TokenError("parece un JWE (5 segmentos); clpip 0.1 solo maneja JWS firmados")
    if len(parts) != 3:
        raise TokenError(
            f"un JWS tiene 3 segmentos separados por puntos; este tiene {len(parts)}"
        )

    header_b64, payload_b64, signature_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
        payload = json.loads(b64url_decode(payload_b64))
    except json.JSONDecodeError as exc:
        raise TokenError(f"header o payload no es JSON valido: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenError("header y payload deben ser objetos JSON")

    return Token(
        header=header,
        payload=payload,
        signature=b64url_decode(signature_b64),
        header_b64=header_b64,
        payload_b64=payload_b64,
        signature_b64=signature_b64,
    )


def build(header: dict, payload: dict, signature: bytes) -> str:
    """Arma un JWS compacto a partir de sus tres piezas."""
    h = encode_segment(header)
    p = encode_segment(payload)
    s = b64url_encode(signature)
    return f"{h}.{p}.{s}"


def hmac_sign(header: dict, payload: dict, key: bytes, alg: str) -> str:
    """Firma con HMAC. Usado por los ataques de confusion de algoritmo."""
    hash_fn = HMAC_HASHES.get(alg)
    if hash_fn is None:
        raise TokenError(f"algoritmo HMAC no soportado: {alg}")
    signing_input = f"{encode_segment(header)}.{encode_segment(payload)}".encode("ascii")
    mac = hmac.new(key, signing_input, hash_fn).digest()
    return build(header, payload, mac)
