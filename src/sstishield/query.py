"""Question checking and hit assembly.

A question names one engine, a floor on the severity and a take.  The check is
strict: exactly the three keys, an engine from the documented set (casing is
folded, matching the intake), a floor inside the scale and a take inside the
window.  Booleans are not integers here.  A refused question is not a request
and moves nothing: the caller checks before any counter or the store is touched.

Assembly walks the engine bucket, already ordered loudest first, and stops at
the first render under the floor or once the take is filled.  The walk charges
one unit per answered question on a cache miss, one per posting touched and one
per hit assembled; a warm answer is free because the store already did the
walking.
"""

from __future__ import annotations

from . import Budget

SCORE_MIN = 0
SCORE_MAX = 100
TAKE_MIN = 1
TAKE_MAX = 40
ENGINES = ("jinja2", "twig", "freemarker", "velocity", "erb", "handlebars")


def check(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if set(spec) != {"engine", "min_severity", "take"}:
        return False, "bad_fields"

    engine = spec["engine"]
    if not isinstance(engine, str) or engine.lower() not in ENGINES:
        return False, "bad_engine"

    floor = spec["min_severity"]
    if isinstance(floor, bool) or not isinstance(floor, int):
        return False, "bad_floor"
    if floor < SCORE_MIN or floor > SCORE_MAX:
        return False, "bad_floor"

    take = spec["take"]
    if isinstance(take, bool) or not isinstance(take, int):
        return False, "bad_take"
    if take < TAKE_MIN or take > TAKE_MAX:
        return False, "bad_take"

    return True, ""


def _fold_engine(engine):
    return engine.lower()


def _hit(record):
    return {
        "id": record["id"],
        "stamp": record["stamp"],
        "engine": record["engine"],
        "template": record["template"],
        "severity": record["severity"],
    }


def run(index, cache, spec, budget=None):
    """Assemble the hit list for an already checked question."""
    budget = budget if budget is not None else Budget()
    engine = _fold_engine(spec["engine"])
    floor = spec["min_severity"]
    take = spec["take"]
    key = (engine, floor, take)

    cached = cache.fetch(key)
    if cached is not None:
        # The store hands out fresh copies; a warm answer costs no units.
        return cached

    budget.spend(1)
    hits = []
    by_id = index["records_by_id"]
    for rid in index["postings"].get(engine, ()):
        budget.spend(1)
        record = by_id[rid]
        if record["severity"] < floor:
            # Buckets are severity-descending, so every later row is below.
            break
        hits.append(_hit(record))
        budget.spend(1)
        if len(hits) >= take:
            break

    cache.store(key, hits)
    # Return a copy distinct from the resident list; callers own what they get.
    return [dict(hit) for hit in hits]
