"""Specification edge cases for DMARC aggregate reports."""

from __future__ import annotations

import pytest

from dmarcagg import (
    STAGES,
    aligned,
    canonical_records,
    derive_disposition,
    process_report,
)

BEGIN = "2026-06-01T00:00:00Z"
END = "2026-06-02T00:00:00Z"
IDENT = "a1b2c3d4e5f60718"


def meta(p="reject", sp="quarantine", pct=100, adkim="s", aspf="s",
         domain="example.org", begin=BEGIN, end=END, ident=IDENT):
    return (
        "report|org=example.net|id=%s|begin=%s|end=%s|domain=%s|p=%s|sp=%s|pct=%d|adkim=%s|aspf=%s"
        % (ident, begin, end, domain, p, sp, pct, adkim, aspf)
    )


def rec(ip="192.0.2.1", count=5, disposition="none", dkim="pass",
        dkim_domain="example.org", spf="pass", spf_domain="example.org",
        sender="example.org"):
    return (
        "record|ip=%s|count=%s|disposition=%s|dkim=%s|dkim_domain=%s|spf=%s|spf_domain=%s|from=%s"
        % (ip, count, disposition, dkim, dkim_domain, spf, spf_domain, sender)
    )


@pytest.mark.parametrize("ip", ["1.2.3.4.5", "256.0.0.1", "1.2.3", " 1.2.3.4"])
def test_bad_ipv4_rejected_at_records(ip):
    outcome = process_report(meta() + ";" + rec(ip=ip))
    assert outcome["state"] == "rejected"
    assert outcome["stage"] == "records"
    assert outcome["stages"] == list(STAGES[:3])


@pytest.mark.parametrize("count", ["0", "0100000", "100001", "-1", "1.0"])
def test_bad_counts_rejected_at_records(count):
    outcome = process_report(meta() + ";" + rec(count=count))
    assert outcome["stage"] == "records"
    assert outcome["stages"] == ["parse", "metadata", "records"]


def test_identical_records_merge_and_counts_add():
    text = meta() + ";" + rec(count=5) + ";" + rec(count=5)
    outcome = process_report(text)
    assert outcome["state"] == "accepted"
    assert outcome["records"] == 1
    assert outcome["total"] == 10


@pytest.mark.parametrize("ident", ["a1b2c3d4e5f6071", "a1b2c3d4e5f607180",
                                   "A1B2C3D4E5F60718", "0xa1b2c3d4e5f60718",
                                   "a1b2c3d4e5f60718" * 3])
def test_bad_identifiers_rejected_at_metadata(ident):
    outcome = process_report(meta(ident=ident) + ";" + rec())
    assert outcome["stage"] == "metadata"
    assert outcome["stages"] == ["parse", "metadata"]


def test_zero_length_window_is_allowed():
    outcome = process_report(meta(begin=BEGIN, end=BEGIN) + ";" + rec())
    assert outcome["state"] == "accepted"


def test_seven_days_is_allowed_eight_is_not():
    ok = process_report(meta(begin="2026-06-01T00:00:00Z", end="2026-06-07T23:59:59Z") + ";" + rec())
    assert ok["state"] == "accepted"
    bad = process_report(meta(begin="2026-06-01T00:00:00Z", end="2026-06-08T00:00:01Z") + ";" + rec())
    assert bad["stage"] == "metadata"


@pytest.mark.parametrize("pct", ["-1", "101", "0100", "00", "1.5", "1e2"])
def test_bad_pct_rejected_at_metadata(pct):
    text = (
        "report|org=example.net|id=%s|begin=%s|end=%s|domain=example.org|p=reject|sp=quarantine|pct=%s|adkim=s|aspf=s"
        % (IDENT, BEGIN, END, pct)
    )
    assert process_report(text + ";" + rec())["stage"] == "metadata"


def test_pct_zero_and_one_hundred_bounds():
    assert process_report(meta(pct=0) + ";" + rec(disposition="quarantine", dkim="fail", spf="fail"))["state"] == "accepted"
    assert process_report(meta(pct=100) + ";" + rec(disposition="reject", dkim="fail", spf="fail"))["state"] == "accepted"


def test_alignment_suffix_near_miss_is_not_same_org():
    assert aligned("example.com", "example.org", "r") is False
    assert aligned("mail.example.com", "example.com", "r") is True
    assert aligned("a.b.example.com", "b.example.com", "r") is True
    assert aligned("sub.example.org", "example.org", "s") is False
    assert aligned("example.org", "example.com", "r") is False


def test_spf_alignment_alone_avoids_disposition():
    verdict = {"dkim": False, "spf": True}
    assert derive_disposition({"p": "reject", "pct": 100}, verdict) == "none"


def test_policy_none_wins_over_sample():
    verdict = {"dkim": False, "spf": False}
    assert derive_disposition({"p": "none", "pct": 0}, verdict) == "none"


def test_quarantine_at_ninety_nine_full_at_hundred():
    verdict = {"dkim": False, "spf": False}
    assert derive_disposition({"p": "reject", "pct": 99}, verdict) == "quarantine"
    assert derive_disposition({"p": "reject", "pct": 100}, verdict) == "reject"
    assert derive_disposition({"p": "quarantine", "pct": 100}, verdict) == "quarantine"


def test_alignment_modes_are_not_defaulted_to_relaxed():
    text = meta(adkim="s", aspf="s") + ";" + rec(
        dkim="pass", dkim_domain="mail.example.org", spf="fail",
        spf_domain="evil.test", disposition="reject",
    )
    assert process_report(text)["state"] == "accepted"


def test_canonical_sort_is_numeric_not_lexicographic():
    def shape(ip, count):
        return {
            "ip": tuple(int(part) for part in ip.split(".")),
            "count": count,
            "disposition": "none",
            "dkim": "pass",
            "dkim_domain": "example.org",
            "spf": "pass",
            "spf_domain": "example.org",
            "from": "example.org",
        }
    ordered = canonical_records((shape("10.0.0.1", 1), shape("9.0.0.1", 1), shape("192.0.2.1", 1)))
    assert [item["ip"] for item in ordered] == [(9, 0, 0, 1), (10, 0, 0, 1), (192, 0, 2, 1)]


def test_rejection_publishes_nothing_and_is_deterministic():
    broken = meta() + ";" + rec(disposition="reject", dkim="pass", spf="pass")
    first = process_report(broken)
    second = process_report(broken)
    assert first == second
    assert first["state"] == "rejected"
    assert first["canonical"] == ""
    assert first["total"] == 0
    assert first["totals"] == {}


def test_record_before_metadata_is_a_parse_error():
    outcome = process_report(rec() + ";" + meta())
    assert outcome["stage"] == "parse"
    assert outcome["stages"] == ["parse"]
