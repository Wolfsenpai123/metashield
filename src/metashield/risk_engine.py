from __future__ import annotations

import re
from typing import Any

PATH_PATTERN = re.compile(
    r"(?:[A-Za-z]:\\|\\\\|/(?:home|users|var|opt)/)",
    re.IGNORECASE,
)


def assess_risk(scan: dict[str, Any]) -> dict[str, Any]:
    """Assign a privacy-risk score from detected metadata."""
    findings: list[dict[str, str]] = []

    metadata = scan["metadata"]

    for key, value in metadata["gps"].items():
        findings.append(
            {
                "field": f"GPS.{key}",
                "value": value,
                "severity": "high",
                "reason": "GPS metadata may reveal the capture location.",
            }
        )

    medium_fields = {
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

    for key, value in metadata["exif"].items():
        severity = "medium" if key in medium_fields else "low"

        if PATH_PATTERN.search(value):
            severity = "high"

        reason_map = {
            "high": "This value may expose an internal path or sensitive context.",
            "medium": "This field may reveal authorship, organisation, software, or context.",
            "low": "This field may reveal device or timing information.",
        }

        findings.append(
            {
                "field": key,
                "value": value,
                "severity": severity,
                "reason": reason_map[severity],
            }
        )

    for key, value in metadata["png_text"].items():
        severity = "high" if PATH_PATTERN.search(value) else "medium"

        findings.append(
            {
                "field": f"PNG.{key}",
                "value": value,
                "severity": severity,
                "reason": "PNG text metadata may reveal authorship or internal context.",
            }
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
