"""Base request/response schema configuration (R18.1).

Every request body the API accepts derives from :class:`RequestModel`. Centralizing
the validation policy here is the structural half of the "validate and reject
malformed input at API boundaries before processing" guarantee (R18.1): a single
model config decides, uniformly, what counts as malformed. The HTTP half — turning
a validation failure into a 422 with field detail *before* any handler body runs —
lives in :mod:`app.core.errors`.

The strict policy is:

* ``extra="forbid"`` — unexpected/unknown fields are rejected rather than silently
  dropped, so a request carrying junk (or an attacker probing for mass-assignment)
  never reaches a handler.
* ``str_strip_whitespace=True`` — surrounding whitespace is trimmed so " " is seen
  as empty by downstream ``min_length`` checks instead of sneaking past them.
* ``validate_assignment=True`` — mutating a validated model re-validates, so a model
  that passed the boundary cannot later be put into an invalid state in a handler.

Because FastAPI validates request bodies against these models *before* the route
function executes, a body that violates the schema is rejected with no handler code
(and therefore no service call, no DB write) having run — exactly Property 30.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class RequestModel(BaseModel):
    """Base class for all inbound request bodies (R18.1).

    Subclass this for every request schema so the strict validation policy is
    applied uniformly at the API boundary. Response/serializer models should keep
    using a plain :class:`pydantic.BaseModel` (they are not an attack surface and
    may legitimately carry extra computed fields).
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        validate_assignment=True,
    )
