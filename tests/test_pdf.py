from pathlib import Path

import pikepdf

from metashield.risk_engine import assess_risk
from metashield.sanitizers.pdf import sanitize_pdf
from metashield.scanner import scan_file


def _create_pdf(path: Path, *, author: str | None = None) -> None:
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(200, 200))

    if author:
        pdf.docinfo["/Author"] = author
        pdf.docinfo["/Creator"] = "MetaShield Test Generator"

    pdf.save(path, fix_metadata_version=False)


def test_scans_pdf_document_info(tmp_path: Path) -> None:
    source = tmp_path / "private.pdf"
    _create_pdf(source, author="Phan Thien Quang")

    result = scan_file(source)
    risk = assess_risk(result)

    assert result["format"] == "PDF"
    assert result["metadata"]["pdf_docinfo"]["Author"] == "Phan Thien Quang"
    assert risk["risk_level"] == "MEDIUM"


def test_sanitize_pdf_removes_document_metadata(tmp_path: Path) -> None:
    source = tmp_path / "private.pdf"
    cleaned = tmp_path / "private_clean.pdf"

    _create_pdf(source, author="Phan Thien Quang")

    output = sanitize_pdf(source, cleaned)

    assert output == cleaned
    assert source.exists()
    assert cleaned.exists()

    result = scan_file(cleaned)
    risk = assess_risk(result)

    assert result["metadata"]["pdf_docinfo"] == {}
    assert result["metadata"]["pdf_xmp"] == {}
    assert risk["risk_level"] == "NONE"
