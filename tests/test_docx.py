from pathlib import Path

from docx import Document

from metashield.risk_engine import assess_risk
from metashield.sanitizers.docx import sanitize_docx
from metashield.scanner import scan_file


def _create_docx(path: Path) -> None:
    document = Document()
    document.add_paragraph("Safe MetaShield test document.")

    properties = document.core_properties
    properties.author = "Phan Thien Quang"
    properties.last_modified_by = "MetaShield Test Generator"
    properties.title = "Internal Portfolio Draft"
    properties.subject = "Resume Review"
    properties.keywords = "internal, portfolio, private"
    properties.comments = "Remove metadata before external sharing."

    document.save(path)


def test_scans_docx_core_properties(tmp_path: Path) -> None:
    source = tmp_path / "private.docx"
    _create_docx(source)

    result = scan_file(source)
    risk = assess_risk(result)

    assert result["format"] == "DOCX"
    assert result["metadata"]["docx_core"]["Creator"] == "Phan Thien Quang"
    assert result["metadata"]["docx_core"]["Title"] == "Internal Portfolio Draft"
    assert risk["risk_level"] == "HIGH"


def test_sanitize_docx_removes_supported_metadata(tmp_path: Path) -> None:
    source = tmp_path / "private.docx"
    cleaned = tmp_path / "private_clean.docx"

    _create_docx(source)

    output = sanitize_docx(source, cleaned)

    assert output == cleaned
    assert source.exists()
    assert cleaned.exists()

    result = scan_file(cleaned)
    risk = assess_risk(result)

    assert result["metadata"]["docx_core"] == {}
    assert result["metadata"]["docx_app"] == {}
    assert result["metadata"]["docx_custom"] == {}
    assert risk["risk_level"] == "NONE"
