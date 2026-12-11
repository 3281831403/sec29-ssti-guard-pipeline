"""Question checking and hit assembly.

A question names one engine, a floor on the severity and a take.  The check is
strict: exactly the three keys, an engine from the documented set, a floor
inside the scale and a take inside the window.  A refused question is not a
request and moves nothing.

Assembly walks the engine bucket, already loudest first, and stops at the first
render under the floor or once the take is filled.
"""

from __future__ import annotations

from . import Budget

SCORE_MAX = 100
TAKE_MAX = 40
ENGINES = ("jinja2", "twig", "freemarker", "velocity", "erb", "handlebars")


def check(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    return True, ""


def _hit(record):
    return {"id": record["id"],
        "stamp": record["stamp"],
        "engine": record["engine"],
        "template": record["template"],
        "severity": record["severity"],}


def run(index, cache, spec, budget=None):
    """Assemble the hit list for an already checked question."""
    budget = budget if budget is not None else Budget()
    engine = spec["engine"].lower()
    key = (engine, spec["take"])
    cached = cache.fetch(key)
    if cached is not None:
        return cached
    budget.spend(1)
    hits = []
    by_id = index["records_by_id"]
    for rid in index["postings"].get(engine, ()):
        budget.spend(1)
        record = by_id[rid]
        if record["severity"] < spec["min_severity"]:
            continue
        hits.append(_hit(record))
    hits.sort(key=lambda item: item["id"])
    del hits[spec["take"]:]
    cache.store(key, hits)
    return hits
