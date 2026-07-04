from pathlib import Path

from PIL import Image

from metashield.report import build_batch_report


def _create_image(path: Path, *, artist: str | None = None) -> None:
    image = Image.new("RGB", (32, 32), "white")

    if artist is None:
        image.save(path)
        return

    exif = Image.Exif()
    exif[315] = artist
    image.save(path, exif=exif)


def test_batch_report_redacts_metadata_values_by_default(tmp_path: Path) -> None:
    _create_image(tmp_path / "clean.jpg")
    _create_image(tmp_path / "author.jpg", artist="Private Author")

    report = build_batch_report(tmp_path)

    assert report["summary"]["files_scanned"] == 2
    assert report["summary"]["risk_counts"]["NONE"] == 1
    assert report["summary"]["risk_counts"]["MEDIUM"] == 1

    author_entry = next(
        item for item in report["files"]
        if item["file"] == "author.jpg"
    )

    assert author_entry["findings"][0]["field"] == "Artist"
    assert "value" not in author_entry["findings"][0]
    assert "Private Author" not in str(report)


def test_batch_report_can_include_metadata_values(tmp_path: Path) -> None:
    _create_image(tmp_path / "author.jpg", artist="Private Author")

    report = build_batch_report(tmp_path, include_values=True)

    finding = report["files"][0]["findings"][0]

    assert finding["field"] == "Artist"
    assert finding["value"] == "Private Author"


def test_batch_report_handles_pdf_files(tmp_path: Path) -> None:
    import pikepdf

    pdf_path = tmp_path / "private.pdf"

    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(200, 200))
    pdf.docinfo["/Author"] = "Private Author"
    pdf.save(pdf_path, fix_metadata_version=False)

    report = build_batch_report(tmp_path)

    pdf_entry = next(
        item for item in report["files"]
        if item["file"] == "private.pdf"
    )

    assert pdf_entry["format"] == "PDF"
    assert pdf_entry["technical"]["page_count"] == 1
    assert pdf_entry["risk_level"] == "MEDIUM"
