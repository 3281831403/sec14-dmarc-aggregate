"""Public smoke tests for DMARC aggregate reports."""

from __future__ import annotations

import pytest

from dmarcagg import (
    STAGES,
    aligned,
    align_record,
    canonical_records,
    derive_disposition,
    org_domain,
    parse_report,
    process_report,
    summarize,
)

BEGIN = "2026-06-01T00:00:00Z"
END = "2026-06-02T00:00:00Z"
IDENT = "a1b2c3d4e5f60718"


def meta(p="reject", sp="quarantine", pct=100, adkim="s", aspf="s",
         domain="example.org", begin=BEGIN, end=END, ident=IDENT, org="example.net"):
    return (
        "report|org=%s|id=%s|begin=%s|end=%s|domain=%s|p=%s|sp=%s|pct=%d|adkim=%s|aspf=%s"
        % (org, ident, begin, end, domain, p, sp, pct, adkim, aspf)
    )


def rec(ip, count, disposition, dkim, dkim_domain, spf, spf_domain, sender):
    return (
        "record|ip=%s|count=%d|disposition=%s|dkim=%s|dkim_domain=%s|spf=%s|spf_domain=%s|from=%s"
        % (ip, count, disposition, dkim, dkim_domain, spf, spf_domain, sender)
    )


ONE = rec("192.0.2.1", 5, "none", "pass", "example.org", "pass", "example.org", "example.org")
TWO = rec("192.0.2.2", 3, "reject", "fail", "evil.test", "fail", "evil.test", "example.org")
REPORT = meta() + ";" + ONE + ";" + TWO


def test_report_grammar_is_closed() -> None:
    report = parse_report(REPORT)
    assert len(report["meta"]) == 10
    assert len(report["records"]) == 2
    assert report["records"][0]["ip"] == "192.0.2.1"
    for broken in (
        REPORT + ";" + meta(),
        REPORT.replace("|p=reject", "|p=reject|p=reject", 1),
        REPORT.replace("|spf=pass", "", 1),
        REPORT + ";notice|kind=hello",
        REPORT.replace("|adkim=s", "|adkim=s|extra=1"),
        REPORT.replace("record|ip=", "row|ip="),
        ";".join([meta()] + [ONE] * 17),
    ):
        with pytest.raises(ValueError):
            parse_report(broken)
    assert process_report(REPORT)["stages"] == list(STAGES)
    assert process_report(REPORT.replace(IDENT, IDENT.upper()))["stage"] == "metadata"


def test_metadata_window_and_policy_bounds() -> None:
    week_end = "2026-06-08T00:00:00Z"
    accepted = process_report(meta(end=week_end) + ";" + ONE, )
    assert accepted["state"] == "accepted"
    over = process_report(meta(end="2026-06-08T00:00:01Z") + ";" + ONE)
    assert over["stage"] == "metadata"
    assert over["stages"] == ["parse", "metadata"]
    for broken in (
        meta(p="drop"),
        meta(sp="quarantine2"),
        meta(pct=101),
        meta(adkim="x"),
        meta(ident=IDENT.upper()),
        meta(begin=END, end=BEGIN),
    ):
        outcome = process_report(broken + ";" + ONE)
        assert outcome["state"] == "rejected"
        assert outcome["stage"] in ("metadata",)
    assert org_domain("mail.example.org") == "example.org"
    assert org_domain("example.org") == "example.org"
    assert org_domain("localhost") == "localhost"


def test_alignment_modes_respect_label_boundaries() -> None:
    assert aligned("example.org", "example.org", "s") is True
    assert aligned("mail.example.org", "example.org", "s") is False
    assert aligned("mail.example.org", "example.org", "r") is True
    assert aligned("notexample.org", "example.org", "r") is False
    assert aligned("example.org", "mail.example.org", "r") is True
    strict_report = meta() + ";" + rec(
        "192.0.2.7", 2, "reject", "pass", "mail.example.org", "fail", "evil.test", "example.org"
    )
    outcome = process_report(strict_report)
    assert outcome["state"] == "accepted"
    assert outcome["total"] == 2
    verdict = align_record(
        {
            "dkim": "pass",
            "dkim_domain": "notexample.org",
            "spf": "fail",
            "spf_domain": "evil.test",
            "from": "example.org",
        },
        {"adkim": "r", "aspf": "r"},
    )
    assert verdict == {"dkim": False, "spf": False}


def test_disposition_follows_the_sampled_policy() -> None:
    both = {"dkim": True, "spf": False}
    assert derive_disposition({"p": "reject", "pct": 100}, both) == "none"
    assert derive_disposition({"p": "none", "pct": 50}, {"dkim": False, "spf": False}) == "none"
    assert derive_disposition({"p": "reject", "pct": 100}, {"dkim": False, "spf": False}) == (
        "reject"
    )
    assert derive_disposition({"p": "reject", "pct": 99}, {"dkim": False, "spf": False}) == (
        "quarantine"
    )
    assert derive_disposition({"p": "quarantine", "pct": 100}, {"dkim": False, "spf": False}) == (
        "quarantine"
    )
    sampled = meta(pct=50) + ";" + rec(
        "192.0.2.9", 4, "quarantine", "fail", "evil.test", "fail", "evil.test", "example.org"
    )
    assert process_report(sampled)["state"] == "accepted"
    wrong = meta() + ";" + rec(
        "192.0.2.9", 4, "none", "fail", "evil.test", "fail", "evil.test", "example.org"
    )
    refused = process_report(wrong)
    assert refused["stage"] == "policy"
    assert refused["reason"] == "disposition_mismatch"
    assert refused["stages"] == ["parse", "metadata", "records", "align", "policy"]


def shape(ip, count, disposition, sender="example.org"):
    return {
        "ip": tuple(int(part) for part in ip.split(".")),
        "count": count,
        "disposition": disposition,
        "dkim": "pass",
        "dkim_domain": sender,
        "spf": "pass",
        "spf_domain": sender,
        "from": sender,
    }


def test_report_walk_merges_sorts_and_counts() -> None:
    outcome = process_report(REPORT)
    assert outcome["state"] == "accepted"
    assert outcome["stage"] == "emit"
    assert outcome["stages"] == list(STAGES)
    assert outcome["records"] == 2
    assert outcome["total"] == 8
    assert outcome["totals"] == {"none": 5, "quarantine": 0, "reject": 3}
    assert outcome["canonical"] == "192.0.2.1:5:none;192.0.2.2:3:reject"
    assert process_report(REPORT) == outcome
    merged = REPORT + ";" + ONE
    doubled = process_report(merged)
    assert doubled["records"] == 2
    assert doubled["total"] == 13
    assert doubled["totals"]["none"] == 10
    ordered = meta() + ";" + rec(
        "10.0.0.1", 1, "none", "pass", "example.org", "pass", "example.org", "example.org"
    ) + ";" + rec(
        "9.0.0.1", 1, "none", "pass", "example.org", "pass", "example.org", "example.org"
    )
    sorted_outcome = process_report(ordered)
    assert sorted_outcome["canonical"].startswith("9.0.0.1:1:none;10.0.0.1:1:none")
    zero = process_report(meta() + ";" + rec(
        "192.0.2.5", 0, "reject", "fail", "evil.test", "fail", "evil.test", "example.org"
    ))
    assert zero["stage"] == "records"
    assert zero["stages"] == ["parse", "metadata", "records"]
    records = canonical_records(
        (shape("192.0.2.1", 5, "none"), shape("192.0.2.2", 3, "reject"))
    )
    assert summarize(records) == {"none": 5, "quarantine": 0, "reject": 3}
    assert summarize((shape("192.0.2.1", 2, "none"),))["reject"] == 0