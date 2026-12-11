"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
The last line repeats the readings in machine readable form.
"""

from __future__ import annotations

import gc
import json
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sstishield import Budget, index, pipeline  # noqa: E402


import random
import re

CORPUS = 450
BAD = 22
QUERIES = 30
CAPACITY = 8

LARGE_CORPUS = 4500
LARGE_BAD = 220
LARGE_QUERIES = 300

ACC_MIN = 0.95
QOPS_MAX = 263
QOPS_ONE_MAX = 79
WARM_RATIO_MAX = 0.05
BYTES_MAX = 25380
BUILD_MAX = 1821
LARGE_QOPS_MAX = 2717
MEM_MAX = 2557898
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 1, 4, 7)

ENGINES = ("jinja2", "twig", "freemarker", "velocity", "erb", "handlebars")
SCOPES = ("user", "staff", "admin")
FLOORS = (0, 25, 50, 75)
BUCKETS = ENGINES
VALUE_KEY = "severity"
HIT_KEYS = {"id", "stamp", "engine", "template", "severity"}
REPORT_KEYS = {"accepted", "rejected", "reject_reasons", "records", "engines",
               "requests", "hits", "cache_hits", "cache_misses", "top_engines",
               "version"}
TOP_KEY = "top_engines"
BUCKET_KEY = "engines"
CODES = ("bad_fields", "bad_stamp", "bad_engine", "bad_template", "bad_payload",
         "bad_scope")

_TEMPLATE = re.compile(r"^tpl-[0-9]{6}$")
_PAYLOAD = re.compile(r"^[!-~]{1,200}$")
_DIGIT = re.compile(r"[0-9]")

PAYLOADS = (
    "{{7*7}}",
    "${7*7}",
    "#{7*7}",
    "<%=7*7%>",
    "%{7*7}",
    "{{config.items()}}",
    "{{self.__class__.__mro__}}",
    "{{request|attr('application')}}",
    "{{''.__class__.__mro__[1].__subclasses__()}}",
    "{{user.name}}",
    "order-42",
    "hello",
    "twig|join",
    "../../etc/passwd",
    "{{__globals__}}",
    "a" * 140,
)


def scan_ref(payload, scope):
    total = 0
    seen = 0
    for mark in ("{{", "}}", "${", "#{", "<%=", "%{"):
        if mark in payload:
            seen += 1
    total += min(36, 18 * seen)
    for name in ("__class__", "__globals__", "__mro__", "_self", "config", "self."):
        if name in payload:
            total += 22
            break
    if "(" in payload and ")" in payload:
        total += 10
    if "|" in payload:
        for name in ("join", "attr", "map", "select", "format"):
            if name in payload:
                total += 8
                break
    if ("*" in payload or "+" in payload) and _DIGIT.search(payload):
        total += 6
    if scope == "admin":
        total += 8
    if len(payload) > 120:
        total += 4
    return min(100, total)


def make_lines(seed, n):
    """Deterministic batch of well formed render requests."""
    rng = random.Random(seed)
    stamp = 1655000000
    out = []
    for _ in range(n):
        stamp += rng.randint(1, 12)
        engine = rng.choice(ENGINES)
        template = "tpl-%06d" % rng.randint(0, 999999)
        payload = rng.choice(PAYLOADS)
        scope = rng.choice(SCOPES)
        out.append("%d;%s;%s;%s;%s" % (stamp, engine, template, payload, scope))
    return out


def bad_lines():
    """Twenty-two broken lines spread over the six refusal codes."""
    s = "1655000000"
    e = "jinja2"
    t = "tpl-000123"
    p = "{{7*7}}"
    return [
        "no-semicolons-here",
        "%s;%s;%s;%s" % (s, e, t, p),
        "%s;%s;%s;%s;user;extra" % (s, e, t, p),
        "%s;%s;%s" % (s, e, t),
        "",
        "165500000;%s;%s;%s;user" % (e, t, p),
        "1200000000;%s;%s;%s;user" % (e, t, p),
        "16550000x0;%s;%s;%s;user" % (e, t, p),
        "%s;django;%s;%s;user" % (s, t, p),
        "%s;;%s;%s;user" % (s, t, p),
        "%s;JINJA;%s;%s;user" % (s, t, p),
        "%s;%s;123456;%s;user" % (s, e, p),
        "%s;%s;tpl-0012;%s;user" % (s, e, p),
        "%s;%s;tpl-00a123;%s;user" % (s, e, p),
        "%s;%s;TPL-000123;%s;user" % (s, e, p),
        "%s;%s;%s;hello world;user" % (s, e, t),
        "%s;%s;%s;;user" % (s, e, t),
        "%s;%s;%s;%s;user" % (s, e, t, "a" * 260),
        "%s;%s;%s;%s;" % (s, e, t, p),
        "%s;%s;%s;%s;root" % (s, e, t, p),
        "%s;%s;%s;%s;SUPERUSER" % (s, e, t, p),
        "%s;%s;%s;%s;user\tx" % (s, e, t, p),
    ]


def malformed_lines():
    """The same twenty-two, read again for the reason tally."""
    return bad_lines()


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` lines that carries ``bad`` broken ones."""
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def upper_lines(seed, n):
    """The batch with engine and scope upper-cased instead."""
    out = []
    for line in make_lines(seed, n):
        stamp, engine, template, payload, scope = line.split(";")
        out.append("%s;%s;%s;%s;%s" % (stamp, engine.upper(), template, payload,
                                       scope.upper()))
    return out


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split(";")
        if len(parts) != 5:
            continue
        stamp_text, engine, template, payload, scope = parts
        if len(stamp_text) != 10 or not stamp_text.isdigit():
            continue
        stamp = int(stamp_text)
        if not 1600000000 <= stamp <= 1900000000:
            continue
        engine = engine.lower()
        if engine not in ENGINES:
            continue
        if not _TEMPLATE.match(template):
            continue
        if len(payload) > 200 or not _PAYLOAD.match(payload):
            continue
        scope = scope.lower()
        if scope not in SCOPES:
            continue
        records.append({
            "id": len(records),
            "stamp": stamp,
            "engine": engine,
            "template": template,
            "payload_len": len(payload),
            "scope": scope,
            "severity": scan_ref(payload, scope),
        })
    return records


def reference_hits(records, spec):
    hits = [
        {
            "id": row["id"],
            "stamp": row["stamp"],
            "engine": row["engine"],
            "template": row["template"],
            "severity": row["severity"],
        }
        for row in records
        if row["engine"] == spec["engine"].lower()
        and row["severity"] >= spec["min_severity"]
    ]
    hits.sort(key=lambda item: (-item["severity"], item["stamp"], item["id"]))
    return hits[: spec["take"]]


def spec_at(engine, floor, take):
    return {"engine": engine, "min_severity": floor, "take": take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        width = take if take is not None else rng.choice((2, 3, 4, 5, 6))
        out.append(spec_at(rng.choice(ENGINES), rng.choice(FLOORS), width))
    return out


def bucket_of(hit):
    return hit["engine"]


def order_key(hit):
    return (-hit["severity"], hit["stamp"], hit["id"])


def folded_ok(hit):
    return hit["engine"] == hit["engine"].lower()


def extra_expected(records):
    return {}


def rollup_reference(records):
    counts = {}
    for row in records:
        counts[row["engine"]] = counts.get(row["engine"], 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"engine": "jinja2", "min_severity": 0},
    {"engine": "jinja2", "min_severity": 0, "take": 5, "extra": 1},
    {"engine": "django", "min_severity": 0, "take": 5},
    {"engine": "", "min_severity": 0, "take": 5},
    {"engine": "jinja2", "min_severity": 0, "take": 0},
    {"engine": "jinja2", "min_severity": 0, "take": 41},
    {"engine": "jinja2", "min_severity": -1, "take": 5},
    {"engine": "jinja2", "min_severity": 101, "take": 5},
    {"engine": "jinja2", "min_severity": True, "take": 5},
    {"engine": "jinja2", "min_severity": 0, "take": True},
    {"engine": 7, "min_severity": 0, "take": 5},
]



def rows():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    budget = Budget()
    state = pipeline.build(lines, capacity=CAPACITY, budget=budget)
    out.append(("intake+build units", budget.units, "<=", BUILD_MAX))
    report = pipeline.summarize(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("payload bytes", len(index.serialize(state["index"])), "<=", BYTES_MAX))

    asked = pipeline.build(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.search(asked, spec)["hits"], reference_hits(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))
    out.append(("question units", asked["budget"].units, "<=", QOPS_MAX))

    tight = pipeline.build(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, take=1):
        pipeline.search(tight, spec)
    out.append(("take1 units", tight["budget"].units, "<=", QOPS_ONE_MAX))

    warm = pipeline.build(lines, capacity=CAPACITY)
    warm_specs = [spec_at(BUCKETS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
    before = warm["budget"].units
    first = [pipeline.search(warm, spec)["hits"] for spec in warm_specs]
    first_cost = warm["budget"].units - before
    before = warm["budget"].units
    second = [pipeline.search(warm, spec)["hits"] for spec in warm_specs]
    second_cost = warm["budget"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", WARM_RATIO_MAX))
    wrong = sum(
        1 for spec, hits in zip(warm_specs, second)
        if ids(hits) != ids(reference_hits(reference, spec))
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.build(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.search(large, spec)["hits"], reference_hits(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4),
                ">=", ACC_MIN))
    out.append(("tenfold units", large["budget"].units, "<=", LARGE_QOPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.build(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.search(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", MEM_MAX))
    out.append(("tenfold accepted", pipeline.summarize(memory_state)["accepted"],
                "==", LARGE_ACCEPTED))

    faulty = pipeline.build(bad_lines())
    out.append(("faulty refused", pipeline.summarize(faulty)["rejected"], "==", BAD))

    probe = pipeline.build(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.search(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same payload",
                1 if index.serialize(one["index"]) == index.serialize(two["index"]) else 0,
                "==", 1))
    out.append(("same summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))
    out.append(("summary keys", len(pipeline.summarize(one)), "==", len(REPORT_KEYS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = rows()
    except Exception as exc:  # pragma: no cover - the shipped build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
