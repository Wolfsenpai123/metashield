from __future__ import annotations

from pathlib import Path
from typing import Any

from PIL import ExifTags, Image

SUPPORTED_EXTENSIONS = {".jpg", ".jpeg", ".png"}

INTERESTING_EXIF_TAGS = {
    "Artist",
    "Copyright",
    "DateTime",
    "DateTimeOriginal",
    "DateTimeDigitized",
    "ImageDescription",
    "Make",
    "Model",
    "Software",
    "XPAuthor",
    "XPComment",
    "XPKeywords",
    "XPSubject",
    "UserComment",
}


def _safe_value(value: Any) -> str:
    if isinstance(value, bytes):
        return f"<binary data: {len(value)} bytes>"

    text = str(value)
    return text[:500] + "…" if len(text) > 500 else text


def _read_gps(exif: Image.Exif) -> dict[str, str]:
    try:
        gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
    except (AttributeError, KeyError, TypeError, ValueError):
        return {}

    if not gps_ifd:
        return {}

    return {
        ExifTags.GPSTAGS.get(tag_id, str(tag_id)): _safe_value(value)
        for tag_id, value in gps_ifd.items()
    }


def scan_image(path: Path) -> dict[str, Any]:
    path = path.expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError("MetaShield v0.1 supports JPEG and PNG only.")

    with Image.open(path) as image:
        exif = image.getexif()

        exif_fields: dict[str, str] = {}
        for tag_id, value in exif.items():
            tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
            if tag_name in INTERESTING_EXIF_TAGS:
                exif_fields[tag_name] = _safe_value(value)

        png_text: dict[str, str] = {}
        if image.format == "PNG":
            for key, value in image.info.items():
                if key.lower() in {
                    "author",
                    "comment",
                    "description",
                    "software",
                    "source",
                    "title",
                }:
                    png_text[key] = _safe_value(value)

        return {
            "file": str(path),
            "format": image.format,
            "technical": {
                "size_bytes": path.stat().st_size,
                "width": image.width,
                "height": image.height,
                "mode": image.mode,
            },
            "metadata": {
                "exif": exif_fields,
                "gps": _read_gps(exif),
                "png_text": png_text,
            },
        }
