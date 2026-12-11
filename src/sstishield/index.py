"""Engine postings over accepted renders.

A question names one engine, so every render is filed under its dialect.  Each
bucket is ordered loudest first (severity descending), ties falling back to the
older stamp and then to intake order, so a reader can stop as soon as the floor
is crossed or the take is filled.

The packed form is one compact JSON document: rows are positional arrays in the
frozen :data:`_ROW` order and the engine table is the only map.  It carries no
clock or process field, so the same batch dumps byte for byte the same bytes
twice and a rebuild from bytes re-serializes identically.
"""

from __future__ import annotations

import json

from . import Budget

_MAGIC = "SS1"
_ROW = ("id", "stamp", "engine", "template", "payload_len", "scope", "severity")


def bucket_of(record):
    """The engine bucket one render belongs to."""
    return record["engine"]


def _rank_key(record):
    return (-record["severity"], record["stamp"], record["id"])


def build(records, budget=None):
    """File every render under its engine, ranked for early stopping.

    Two abstract units per record: one to touch/file the row and one to place
    its posting.  Sorting each bucket is part of filing and costs no separate
    per-item charge.
    """
    budget = budget if budget is not None else Budget()
    postings = {}
    for record in records:
        budget.spend(1)
        bucket = bucket_of(record)
        postings.setdefault(bucket, []).append(record["id"])
        budget.spend(1)
    by_id = {record["id"]: record for record in records}
    for ids in postings.values():
        ids.sort(key=lambda rid: _rank_key(by_id[rid]))
    return {
        "records": records,
        "records_by_id": by_id,
        "postings": postings,
        "vocab": sorted(postings),
    }


def serialize(index):
    """Write the index out as deterministic, compact bytes."""
    payload = {
        "m": _MAGIC,
        "r": [[row[key] for key in _ROW] for row in index["records"]],
        "p": {bucket: list(ids) for bucket, ids in index["postings"].items()},
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild a queryable index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown index payload")
    records = [dict(zip(_ROW, row)) for row in payload["r"]]
    postings = {bucket: list(ids) for bucket, ids in payload["p"].items()}
    return {
        "records": records,
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
    }
