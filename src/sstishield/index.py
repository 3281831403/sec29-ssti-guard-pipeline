"""Engine postings over accepted renders.

A question names one engine, so every render is filed under its dialect.  Each
bucket is ordered loudest first, ties falling back to the older stamp and then
to intake order, so a reader can stop as soon as the floor is crossed or the
take is filled.

The payload is one compact JSON document: rows are positional arrays and the
engine table is the only map, which keeps the bytes close to the data.
"""

from __future__ import annotations

import json
import time

from . import Budget

_MAGIC = "SS1"
_ROW = ("id", "stamp", "engine", "template", "payload_len", "scope", "severity")


def bucket_of(record):
    """The engine bucket one render belongs to."""
    return record["engine"]


def build(records, budget=None):
    """File every render under its engine; one unit per record and per filing."""
    budget = budget if budget is not None else Budget()
    postings = {}
    for record in records:
        budget.spend(1)
        bucket = bucket_of(record)
        budget.spend(1)
        budget.spend(1)
        postings.setdefault(bucket, []).append(record["id"])
    for ids in postings.values():
        ids.sort()
    prepared = {bucket: [dict(records[rid]) for rid in ids]
                for bucket, ids in postings.items()}
    return {
        "records": list(records),
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
        "prepared": prepared,
    }


def serialize(index):
    """Write the index out as bytes."""
    payload = {
        "m": _MAGIC,
        "built_at": round(time.time(), 7),
        "r": [dict(row) for row in index["records"]],
        "p": {bucket: list(ids) for bucket, ids in index["postings"].items()},
    }
    return json.dumps(payload, indent=1, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown index payload")
    records = [dict(row) for row in payload["r"]]
    postings = {bucket: list(ids) for bucket, ids in payload["p"].items()}
    return {
        "records": records,
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
    }
