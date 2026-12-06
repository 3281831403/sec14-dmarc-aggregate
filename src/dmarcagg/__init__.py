"""Public interface for the sec14-dmarc-aggregate exercise."""

from .report import (
    STAGES,
    align_record,
    aligned,
    canonical_records,
    derive_disposition,
    org_domain,
    parse_report,
    process_report,
    summarize,
)

__all__ = [
    "STAGES",
    "align_record",
    "aligned",
    "canonical_records",
    "derive_disposition",
    "org_domain",
    "parse_report",
    "process_report",
    "summarize",
]