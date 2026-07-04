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


def _is_internal_path(value: str) -> bool:
    return bool(PATH_PATTERN.search(value))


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
        severity = "high" if _is_internal_path(value) else (
            "medium" if key in image_medium_fields else "low"
        )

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

    # PNG text
    for key, value in metadata.get("png_text", {}).items():
        severity = "high" if _is_internal_path(value) else "medium"

        _add_finding(
            findings,
            field=f"PNG.{key}",
            value=value,
            severity=severity,
            reason="PNG text metadata may reveal authorship or internal context.",
        )

    # PDF metadata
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
            severity = "high" if _is_internal_path(value) else (
                "medium" if key in pdf_medium_fields else "low"
            )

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

    # DOCX core properties
    docx_core_medium_fields = {
        "Title",
        "Subject",
        "Creator",
        "Keywords",
        "Description",
        "LastModifiedBy",
        "Category",
        "ContentStatus",
    }

    for key, value in metadata.get("docx_core", {}).items():
        severity = "high" if _is_internal_path(value) else (
            "medium" if key in docx_core_medium_fields else "low"
        )

        _add_finding(
            findings,
            field=f"DOCX.Core.{key}",
            value=value,
            severity=severity,
            reason=(
                "This value may expose an internal path or sensitive context."
                if severity == "high"
                else "DOCX core properties may reveal author identity, document "
                "context, revision history, or timestamps."
            ),
        )

    # DOCX application properties
    docx_app_medium_fields = {"Template", "Manager", "Company"}

    for key, value in metadata.get("docx_app", {}).items():
        severity = "high" if _is_internal_path(value) else (
            "medium" if key in docx_app_medium_fields else "low"
        )

        _add_finding(
            findings,
            field=f"DOCX.App.{key}",
            value=value,
            severity=severity,
            reason=(
                "This value may expose an internal path or sensitive context."
                if severity == "high"
                else "DOCX application properties may reveal organisation, "
                "template, or software details."
            ),
        )

    # DOCX custom properties
    for key, value in metadata.get("docx_custom", {}).items():
        severity = "high" if _is_internal_path(value) else "medium"

        _add_finding(
            findings,
            field=f"DOCX.Custom.{key}",
            value=value,
            severity=severity,
            reason=(
                "This value may expose an internal path or sensitive context."
                if severity == "high"
                else "Custom DOCX metadata may reveal internal business context."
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
