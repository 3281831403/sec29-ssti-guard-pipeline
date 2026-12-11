"""Template render triage.

Stages pass plain dicts.  These shapes are the frozen contract:

    Record = {"id": int, "stamp": int, "engine": str, "template": str,
              "payload_len": int, "scope": str, "severity": int}
    Hit    = {"id": int, "stamp": int, "engine": str, "template": str,
              "severity": int}
    Spec   = {"engine": str, "min_severity": int, "take": int}

``engine`` is the template dialect the render farm used.  The payload itself
never leaves the intake: only its length, the scope it was rendered under and
``severity`` travel on.  ``severity`` grows with the expression delimiters a
payload carries, with names that reach into the runtime, with a call or a
filter chain, with arithmetic done in the expression and with the breath of the
scope, up to a documented ceiling.

Every stage charges abstract units for the items it touches.  A caller may hand
in a :class:`Budget`; without one the stage charges a throw-away Budget, so
accounting never survives a call and two runs of the same batch read the same.
"""

from __future__ import annotations

__all__ = ["Budget", "ENGINES", "__version__"]

__version__ = "1"

ENGINES = ("jinja2", "twig", "freemarker", "velocity", "erb", "handlebars")


class Budget:
    """Accumulates abstract work units for the stages that touch items."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def spend(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def clear(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Budget(units=%d)" % self.units
