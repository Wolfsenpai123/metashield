from __future__ import annotations

import re
from typing import Any

PATH_PATTERN = re.compile(
    r"(?:[A-Za-z]:\\|\\\\|/(?:home|users|var|opt)/)",
    re.IGNORECASE,
)


def _add_finding(
    findings: list[dict[str, str]],
    *,
    field: str,
    value: str,
    severity: str,
    reason: str,
) -> None:
    findings.append(
        {
            "field": field,
            "value": value,
            "severity": severity,
            "reason": reason,
        }
    )


def assess_risk(scan: dict[str, Any]) -> dict[str, Any]:
    """Assign a privacy-risk score from supported detected metadata."""
    findings: list[dict[str, str]] = []
    metadata = scan["metadata"]

    # Image GPS
    for key, value in metadata.get("gps", {}).items():
        _add_finding(
            findings,
            field=f"GPS.{key}",
            value=value,
            severity="high",
            reason="GPS metadata may reveal the capture location.",
        )

    # Image EXIF
    image_medium_fields = {
        "Artist",
        "Copyright",
        "ImageDescription",
        "Software",
        "XPAuthor",
        "XPComment",
        "XPKeywords",
        "XPSubject",
        "UserComment",
    }

    for key, value in metadata.get("exif", {}).items():
        severity = "medium" if key in image_medium_fields else "low"

        if PATH_PATTERN.search(value):
            severity = "high"

        _add_finding(
            findings,
            field=key,
            value=value,
            severity=severity,
            reason=(
                "This value may expose an internal path or sensitive context."
                if severity == "high"
                else "This field may reveal authorship, software, device, or context."
            ),
        )

    # PNG text metadata
    for key, value in metadata.get("png_text", {}).items():
        severity = "high" if PATH_PATTERN.search(value) else "medium"

        _add_finding(
            findings,
            field=f"PNG.{key}",
            value=value,
            severity=severity,
            reason="PNG text metadata may reveal authorship or internal context.",
        )

    # PDF DocumentInfo and XMP metadata
    pdf_medium_fields = {
        "Author",
        "Creator",
        "Title",
        "Subject",
        "Keywords",
        "Company",
        "Manager",
        "dc:title",
        "dc:creator",
        "dc:description",
        "dc:subject",
        "pdf:Keywords",
        "xmp:CreatorTool",
    }

    for source_name in ("pdf_docinfo", "pdf_xmp"):
        for key, value in metadata.get(source_name, {}).items():
            severity = "medium" if key in pdf_medium_fields else "low"

            if PATH_PATTERN.search(value):
                severity = "high"

            _add_finding(
                findings,
                field=f"PDF.{key}",
                value=value,
                severity=severity,
                reason=(
                    "This value may expose an internal path or sensitive context."
                    if severity == "high"
                    else "PDF metadata may reveal authorship, document context, "
                    "software, or timestamps."
                ),
            )

    scores = {"high": 50, "medium": 20, "low": 5}
    score = min(100, sum(scores[item["severity"]] for item in findings))

    if score >= 50:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "NONE"

    return {
        "risk_level": level,
        "risk_score": score,
        "findings": findings,
    }
