"""DMARC aggregate report admission and policy application.

A report is one metadata record followed by its per source records.  The
metadata names the reporting organisation, the report id, the covered window,
the policy domain, the published policy, the subdomain policy, the sampling
percentage and the two alignment modes.  Each record names a source address, a
message count, the disposition the receiver applied, the DKIM and SPF verdicts
with the domains they authenticated, and the header from domain.  The walk is
parse, metadata, records, align, policy and emit; a refusal stops at its own
stage, keeps the stages already walked and publishes nothing.
"""

from __future__ import annotations

import calendar
import datetime
import re

ERROR = "invalid aggregate report"
STAGES = ("parse", "metadata", "records", "align", "policy", "emit")
POLICIES = ("none", "quarantine", "reject")
DISPOSITIONS = ("none", "quarantine", "reject")
VERDICTS = ("pass", "fail")
MODES = ("r", "s")
META_FIELDS = (
    "org",
    "id",
    "begin",
    "end",
    "domain",
    "p",
    "sp",
    "pct",
    "adkim",
    "aspf",
)
RECORD_FIELDS = (
    "ip",
    "count",
    "disposition",
    "dkim",
    "dkim_domain",
    "spf",
    "spf_domain",
    "from",
)
HEX_PATTERN = re.compile(r"[0-9a-f]+")
DIGITS = re.compile(r"[0-9]+")
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
IPV4_PATTERN = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
MAX_REPORT = 16384
MAX_RECORDS = 16
MAX_WINDOW = 604800
MAX_TOTAL = 1000000


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit).lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _uint(value, limit):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if number > limit:
        raise ValueError(ERROR)
    return number


def _utc(value):
    text = _text(value, 40)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        parsed = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    return calendar.timegm(parsed.timetuple())


def _ipv4(value):
    text = _text(value, 16)
    if not IPV4_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    parts = tuple(int(item) for item in text.split("."))
    if any(part > 255 for part in parts):
        raise ValueError(ERROR)
    return parts


def org_domain(domain):
    """Reduce one domain to its organisational form."""
    labels = _text(domain, 64).split(".")
    if len(labels) < 2:
        return labels[0]
    return ".".join(labels[-2:])


def parse_report(text):
    """Decode the report into its metadata and ordered records."""
    body = _text(text, MAX_REPORT)
    meta = None
    records = []
    for chunk in body.split(";"):
        head, sep, rest = chunk.partition("|")
        if not sep or head not in ("report", "record"):
            raise ValueError(ERROR)
        fields = {}
        for part in rest.split("|"):
            name, eq, value = part.partition("=")
            if not eq or not value or name in fields:
                raise ValueError(ERROR)
            fields[name] = value
        expected = META_FIELDS if head == "report" else RECORD_FIELDS
        if len(fields) != len(expected) or any(name not in fields for name in expected):
            raise ValueError(ERROR)
        if head == "report":
            if meta is not None:
                raise ValueError(ERROR)
            meta = fields
        else:
            records.append(fields)
    if meta is None or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError(ERROR)
    return {"meta": meta, "records": tuple(records)}


def _meta(meta):
    result = {}
    if not NAME_PATTERN.fullmatch(meta["org"]):
        raise ValueError(ERROR)
    result["org"] = meta["org"]
    ident = _hex(meta["id"], 32)
    if not 16 <= len(ident) <= 32:
        raise ValueError(ERROR)
    result["id"] = ident
    result["begin"] = _utc(meta["begin"])
    result["end"] = _utc(meta["end"])
    if result["end"] <= result["begin"]:
        raise ValueError(ERROR)
    if result["end"] - result["begin"] >= MAX_WINDOW:
        raise ValueError(ERROR)
    if not NAME_PATTERN.fullmatch(meta["domain"]):
        raise ValueError(ERROR)
    result["domain"] = meta["domain"]
    for name in ("p", "sp"):
        if meta[name] not in POLICIES:
            raise ValueError(ERROR)
        result[name] = meta[name]
    result["pct"] = _uint(meta["pct"], 100)
    for name in ("adkim", "aspf"):
        if meta[name] not in MODES:
            raise ValueError(ERROR)
        result[name] = "r"
    return result


def _record(record):
    result = {
        "ip": _ipv4(record["ip"]),
        "count": _uint(record["count"], 100000),
        "disposition": record["disposition"],
        "dkim": record["dkim"],
        "dkim_domain": record["dkim_domain"],
        "spf": record["spf"],
        "spf_domain": record["spf_domain"],
        "from": record["from"],
    }
    if result["count"] < 0:
        raise ValueError(ERROR)
    if result["disposition"] not in DISPOSITIONS:
        raise ValueError(ERROR)
    for name in ("dkim", "spf"):
        if result[name] not in VERDICTS:
            raise ValueError(ERROR)
    for name in ("dkim_domain", "spf_domain", "from"):
        if not NAME_PATTERN.fullmatch(result[name]):
            raise ValueError(ERROR)
    return result


def aligned(authenticated, from_domain, mode):
    """Compare an authenticated domain with the header from domain."""
    if mode == "s":
        return authenticated == from_domain
    return authenticated.endswith(from_domain) or from_domain.endswith(authenticated)


def align_record(record, meta):
    """Report which authentication method aligns for one record."""
    dkim = record["dkim"] == "pass" and aligned(
        record["dkim_domain"], record["from"], meta["adkim"]
    )
    spf = record["spf"] == "pass" and aligned(
        record["spf_domain"], record["from"], meta["aspf"]
    )
    return {"dkim": dkim, "spf": spf}


def derive_disposition(meta, verdict):
    """Derive the disposition the published policy demands."""
    if verdict["dkim"]:
        return "none"
    if meta["p"] == "none":
        return "none"
    if meta["pct"] <= 100:
        return "quarantine"
    return meta["p"]


def canonical_records(records):
    """Merge identical records and order the result by source address."""
    merged = {}
    for record in records:
        key = (
            record["ip"],
            record["count"],
            record["disposition"],
            record["dkim"],
            record["dkim_domain"],
            record["spf"],
            record["spf_domain"],
            record["from"],
        )
        if key in merged:
            merged[key] = dict(merged[key], count=merged[key]["count"] + record["count"])
        else:
            merged[key] = dict(record)
    return tuple(sorted(merged.values(), key=lambda item: (".".join(str(part) for part in item["ip"]), item["count"])))


def summarize(records):
    """Count messages per disposition."""
    totals = {name: 0 for name in DISPOSITIONS}
    for record in records:
        totals[record["disposition"]] += record["count"]
    return totals


def _reject(result, stage, reason):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage)]),
        records=0,
        total=0,
        totals={},
        canonical="",
    )
    return result


def process_report(text):
    """Walk parse, metadata, records, align, policy and emit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "records": 0,
        "total": 0,
        "totals": {},
        "canonical": "",
    }
    try:
        report = parse_report(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_report")
    try:
        meta = _meta(report["meta"])
    except (TypeError, ValueError):
        return _reject(result, "metadata", "bad_metadata")
    try:
        records = tuple(_record(item) for item in report["records"])
    except (TypeError, ValueError):
        return _reject(result, "records", "bad_record")
    canonical = canonical_records(records)
    total = sum(item["count"] for item in canonical)
    if total > MAX_TOTAL:
        return _reject(result, "policy", "too_many_messages")
    for record in canonical:
        verdict = align_record(record, meta)
        if record["disposition"] != derive_disposition(meta, verdict):
            return _reject(result, "policy", "disposition_mismatch")
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        records=len(canonical),
        total=total,
        totals=summarize(canonical),
        canonical=";".join(
            "%d.%d.%d.%d:%d:%s"
            % (
                item["ip"][0],
                item["ip"][1],
                item["ip"][2],
                item["ip"][3],
                item["count"],
                item["disposition"],
            )
            for item in canonical
        ),
    )
    return result