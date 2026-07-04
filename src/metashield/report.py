from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from metashield.risk_engine import assess_risk
from metashield.scanner import SUPPORTED_EXTENSIONS, scan_image


def _iter_supported_files(directory: Path, recursive: bool) -> list[Path]:
    pattern = "**/*" if recursive else "*"

    return sorted(
        path
        for path in directory.glob(pattern)
        if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS
    )


def _sanitize_findings(
    findings: list[dict[str, str]],
    *,
    include_values: bool,
) -> list[dict[str, str]]:
    safe_findings: list[dict[str, str]] = []

    for finding in findings:
        item = {
            "field": finding["field"],
            "severity": finding["severity"],
            "reason": finding["reason"],
        }

        if include_values:
            item["value"] = finding["value"]

        safe_findings.append(item)

    return safe_findings


def build_batch_report(
    directory: Path,
    *,
    recursive: bool = True,
    include_values: bool = False,
) -> dict[str, Any]:
    """Scan supported images in a directory and return a privacy-risk report."""
    directory = directory.expanduser().resolve()

    if not directory.is_dir():
        raise NotADirectoryError(f"Directory not found: {directory}")

    files = _iter_supported_files(directory, recursive)

    risk_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "NONE": 0,
    }

    entries: list[dict[str, Any]] = []
    errors = 0

    for file_path in files:
        relative_path = str(file_path.relative_to(directory))

        try:
            scan = scan_image(file_path)
            risk = assess_risk(scan)
            risk_counts[risk["risk_level"]] += 1

            entries.append(
                {
                    "file": relative_path,
                    "format": scan["format"],
                    "resolution": (
                        f"{scan['technical']['width']}x"
                        f"{scan['technical']['height']}"
                    ),
                    "risk_level": risk["risk_level"],
                    "risk_score": risk["risk_score"],
                    "findings": _sanitize_findings(
                        risk["findings"],
                        include_values=include_values,
                    ),
                }
            )

        except (OSError, ValueError) as error:
            errors += 1
            entries.append(
                {
                    "file": relative_path,
                    "status": "error",
                    "error": str(error),
                }
            )

    return {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "scan_root": str(directory),
        "recursive": recursive,
        "metadata_values_included": include_values,
        "summary": {
            "supported_files_found": len(files),
            "files_scanned": len(files) - errors,
            "errors": errors,
            "risk_counts": risk_counts,
        },
        "files": entries,
    }


def write_json_report(report: dict[str, Any], output: Path) -> Path:
    """Write a batch report as formatted JSON."""
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    return output
