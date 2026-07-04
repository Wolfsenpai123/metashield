from pathlib import Path

import pytest
from PIL import Image

from metashield.format_validation import detect_file_format
from metashield.scanner import scan_file


def test_detects_jpeg_from_signature(tmp_path: Path) -> None:
    image_path = tmp_path / "photo.jpg"

    image = Image.new("RGB", (16, 16), "white")
    image.save(image_path)

    assert detect_file_format(image_path) == "JPEG"


def test_rejects_extension_mismatch(tmp_path: Path) -> None:
    fake_pdf = tmp_path / "not_really_a_pdf.pdf"

    image = Image.new("RGB", (16, 16), "white")
    image.save(fake_pdf, format="JPEG")

    with pytest.raises(ValueError, match="does not match"):
        scan_file(fake_pdf)


def test_rejects_unknown_file_signature(tmp_path: Path) -> None:
    fake_file = tmp_path / "unknown.pdf"
    fake_file.write_text("This is not a PDF.", encoding="utf-8")

    with pytest.raises(ValueError, match="unrecognized file signature"):
        scan_file(fake_file)
