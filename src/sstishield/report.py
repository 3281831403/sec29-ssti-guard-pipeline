"""Run summary.

Eleven fixed keys and nothing else: the counts an analyst copies into a ticket,
the engine bucket table and the three busiest engines, the two store counters,
the request/hit totals and a version.  The text form is the same document with
sorted keys and no clock field, so two runs over one batch render byte for byte
the same text.
"""

from __future__ import annotations

import json

from . import __version__


def _rollup(records):
    """Top three engines by accepted count, name breaking ties."""
    counts = {}
    for row in records:
        key = row["engine"]
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


# Backwards-compatible private name for the busiest-engine rollup.
_top_engines = _rollup


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    index_obj = state["index"]
    store = state["cache"].stats()
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": len(index_obj["records"]),
        "engines": list(index_obj["vocab"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(store["hits"]),
        "cache_misses": int(store["misses"]),
        "top_engines": _rollup(index_obj["records"]),
        "version": __version__,
    }


def render(report):
    """Render a summary as deterministic text."""
    return json.dumps(report, indent=1, sort_keys=True)
