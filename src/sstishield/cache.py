"""Bounded store for assembled hit lists.

Keys are the full question triple ``(engine, min_severity, take)``, so a
different floor or width never reuses another answer.  When a new key arrives at
a full store the least recently used resident leaves: a review walks one engine
at a time, so the question just asked is the one most likely to come back inside
the hour.  A capacity of zero disables residency entirely.

A stored list is never handed out by reference.  Both keeping and fetching copy
the hit dicts, which keeps a caller that edits its result from poisoning the
next answer, and the store itself never holds a list a caller still owns.
"""

from __future__ import annotations

from collections import OrderedDict


def _copy_hits(hits):
    return [dict(hit) for hit in hits]


class Cache:
    """A small key/value store with a resident cap."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def fetch(self, key):
        if key in self._data:
            self.hits += 1
            self._data.move_to_end(key)
            return _copy_hits(self._data[key])
        self.misses += 1
        return None

    def store(self, key, hits):
        if self.capacity <= 0:
            return
        if key in self._data:
            self._data.move_to_end(key)
            self._data[key] = _copy_hits(hits)
            return
        while len(self._data) >= self.capacity:
            self._data.popitem(last=False)
        self._data[key] = _copy_hits(hits)

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return list(self._data)
