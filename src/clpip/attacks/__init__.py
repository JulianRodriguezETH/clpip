"""Registro de ataques.

Importar un modulo basta para que su generador se registre (via @register).
Para anadir una categoria nueva: crear el modulo, decorar su funcion con
@register("mi_categoria") e importarlo aqui.
"""

from . import alg_none          # noqa: F401  firma / algoritmo 'none'
from . import alg_confusion     # noqa: F401  RS256 -> HS256
from . import empty_key         # noqa: F401  HMAC con clave vacia
from . import unknown_alg       # noqa: F401  valores de alg inventados
from . import claim_types       # noqa: F401  tipos erroneos en exp/nbf
from . import timing            # noqa: F401  ventana temporal
from . import audience          # noqa: F401  aud / iss
from . import header_inject      # noqa: F401  kid / jwk / jku / x5u

from .base import Case, Context, all_generators, generate  # noqa: E402,F401
