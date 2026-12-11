"""Public checks for sec29-ssti-guard-pipeline.

The batch below is generated deterministically, so a failure is reproducible.
Nothing here measures a budget; it pins the contract the counted targets rest
on: what a batch reports about itself, what a hit looks like, how the floor
narrows a bucket, and that a broken line never reaches the payload.
"""

from __future__ import annotations

import json

from sstishield import pipeline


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



def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == len(bad_lines())


def test_hit_shape_and_ranking():
    lines = make_lines(12, 104) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["rejected"] == len(bad_lines())
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert 0 < len(hits) <= 5
    for hit in hits:
        assert set(hit) == HIT_KEYS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["stamp"], int)
        assert isinstance(hit[VALUE_KEY], int)
        assert bucket_of(hit) == BUCKETS[0]
    order = [order_key(hit) for hit in hits]
    assert order == sorted(order)


def test_bucket_selection_and_order():
    lines = make_lines(13, 152) + bad_lines()
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 152
    assert report["records"] == 152
    spec = spec_at(BUCKETS[1], FLOORS[0], 8)
    got = [hit["id"] for hit in pipeline.search(state, spec)["hits"]]
    want = [hit["id"] for hit in reference_hits(reference, spec)]
    assert got
    assert got == want
    assert all(hit[VALUE_KEY] >= FLOORS[0] for hit in pipeline.search(state, spec)["hits"])


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == REPORT_KEYS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    top = report[TOP_KEY] if TOP_KEY else []
    assert isinstance(top, list)
    assert len(top) <= 3
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40
