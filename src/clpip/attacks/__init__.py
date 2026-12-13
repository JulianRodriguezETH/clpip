"""Attack registry.

Importing a module is enough for its generator to register itself (via @register).
To add a new category: create the module, decorate its function with
@register("my_category") and import it here.
"""

from . import alg_none          # noqa: F401  signature / 'none' algorithm
from . import alg_confusion     # noqa: F401  RS256 -> HS256
from . import empty_key         # noqa: F401  HMAC with an empty key
from . import unknown_alg       # noqa: F401  invented alg values
from . import claim_types       # noqa: F401  wrong types in exp/nbf
from . import timing            # noqa: F401  time window
from . import audience          # noqa: F401  aud / iss
from . import header_inject      # noqa: F401  kid / jwk / jku / x5u
from . import sig_tamper        # noqa: F401  signature tampering
from . import crit             # noqa: F401  crit header handling

from .base import Case, Context, all_generators, generate  # noqa: E402,F401
