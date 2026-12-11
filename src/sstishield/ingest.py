"""Intake for template render requests.

One line carries five facts between semicolons:
``stamp;engine;template;payload;scope``.  The stamp is epoch seconds with ten
digits inside the documented window, the engine names the dialect the farm used,
the template identifier is ``tpl-`` and six digits, the payload is the
interpolated value with at most two hundred printable characters, and the scope
is the identity the render ran under.

The payload is scanned once and summarised rather than kept: each expression
delimiter it opens, a name that reaches into the runtime, a call, a filter
chain, arithmetic and an over-long value each add to the severity.  Engine and
scope are folded on the way in, because callers disagree about case and nothing
downstream should have to remember that.

A line is taken whole or refused under the first rule it broke.  Reading a line
costs one unit; taking it costs one more.
"""

from __future__ import annotations

import re

from . import Budget

STAMP_LO = 1600000000
STAMP_HI = 1900000000
STAMP_LEN = 10
PAYLOAD_MAX = 200
LONG_PAYLOAD = 120
SCORE_MAX = 100
ENGINES = ("jinja2", "twig", "freemarker", "velocity", "erb", "handlebars")
SCOPES = ("user", "staff", "admin")
DELIMITERS = ("{{", "}}", "${", "#{", "<%=", "%{")
INTERNALS = ("__class__", "__globals__", "__mro__", "_self", "config", "self.")
FILTERS = ("join", "attr", "map", "select", "format")

# The six documented refusal codes, in canonical validation order.
REASON_CODES = ("bad_fields", "bad_stamp", "bad_engine", "bad_template",
                "bad_payload", "bad_scope")

_TEMPLATE = re.compile(r"^tpl-[0-9]{6}$")
_PAYLOAD = re.compile(r"^[!-~]{1,200}$")
_DIGIT = re.compile(r"[0-9]")

# Fold callers' casing onto the canonical dialect/identity names so every
# record shares the same string objects and buckets line up.
_ENGINE_CANON = {name: name for name in ENGINES}
_SCOPE_CANON = {name: name for name in SCOPES}


def scan(payload, scope):
    """Severity of one payload on an integer scale (0..100)."""
    total = 0
    seen = 0
    for mark in DELIMITERS:
        if mark in payload:
            seen += 1
    total += min(36, 18 * seen)
    for name in INTERNALS:
        if name in payload:
            total += 22
            break
    if "(" in payload and ")" in payload:
        total += 10
    if "|" in payload:
        for name in FILTERS:
            if name in payload:
                total += 8
                break
    if ("*" in payload or "+" in payload) and _DIGIT.search(payload):
        total += 6
    if scope == "admin":
        total += 8
    if len(payload) > LONG_PAYLOAD:
        total += 4
    return min(SCORE_MAX, total)


def parse(lines, budget=None):
    """Split raw lines into records; returns ``(records, reasons)``.

    ``reasons`` always carries all six codes, zero filled, so a summary keeps
    one stable shape for every batch.
    """
    budget = budget if budget is not None else Budget()
    records = []
    reasons = {code: 0 for code in REASON_CODES}

    def refuse(code):
        reasons[code] += 1

    for line in lines:
        budget.spend(1)
        if not isinstance(line, str):
            refuse("bad_fields")
            continue
        parts = line.strip().split(";")
        if len(parts) != 5:
            refuse("bad_fields")
            continue
        stamp_text, engine_text, template, payload, scope_text = parts

        if len(stamp_text) != STAMP_LEN or not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        if stamp < STAMP_LO or stamp > STAMP_HI:
            refuse("bad_stamp")
            continue

        engine = _ENGINE_CANON.get(engine_text.lower())
        if engine is None:
            refuse("bad_engine")
            continue

        if not _TEMPLATE.match(template):
            refuse("bad_template")
            continue

        if len(payload) > PAYLOAD_MAX or not _PAYLOAD.match(payload):
            refuse("bad_payload")
            continue

        scope = _SCOPE_CANON.get(scope_text.lower())
        if scope is None:
            refuse("bad_scope")
            continue

        budget.spend(1)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "engine": engine,
            "template": template,
            "payload_len": len(payload),
            "scope": scope,
            "severity": scan(payload, scope),
        })
    return records, reasons
