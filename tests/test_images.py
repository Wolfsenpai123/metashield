from pathlib import Path

from PIL import Image

from metashield.risk_engine import assess_risk
from metashield.sanitizers.image import sanitize_image
from metashield.scanner import scan_image


def test_detects_author_metadata(tmp_path: Path) -> None:
    image_path = tmp_path / "metadata.jpg"

    image = Image.new("RGB", (32, 32), "white")
    exif = Image.Exif()
    exif[315] = "Nero"
    exif[305] = "MetaShield Test"
    image.save(image_path, exif=exif)

    result = scan_image(image_path)
    risk = assess_risk(result)

    assert result["metadata"]["exif"]["Artist"] == "Nero"
    assert risk["risk_level"] == "MEDIUM"


def test_sanitize_removes_supported_metadata(tmp_path: Path) -> None:
    source = tmp_path / "original.jpg"
    cleaned = tmp_path / "cleaned.jpg"

    image = Image.new("RGB", (32, 32), "white")
    exif = Image.Exif()
    exif[315] = "Phan Thien Quang"
    exif[305] = "MetaShield Test"
    exif[270] = "Internal test image"
    image.save(source, exif=exif)

    output = sanitize_image(source, cleaned)

    assert output == cleaned
    assert source.exists()
    assert cleaned.exists()

    result = scan_image(cleaned)
    risk = assess_risk(result)

    assert result["metadata"]["exif"] == {}
    assert result["metadata"]["gps"] == {}
    assert risk["risk_level"] == "NONE"
