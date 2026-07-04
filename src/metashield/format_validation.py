from __future__ import annotations

from pathlib import Path
import zipfile

EXPECTED_FORMATS = {
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".png": "PNG",
    ".pdf": "PDF",
    ".docx": "DOCX",
}


def detect_file_format(path: Path) -> str | None:
    """Detect supported file format from bytes/package structure."""
    path = path.expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    with path.open("rb") as file:
        header = file.read(8)

    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG"

    if header == b"\x89PNG\r\n\x1a\n":
        return "PNG"

    if header.startswith(b"%PDF-"):
        return "PDF"

    if zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as archive:
                names = set(archive.namelist())

                if (
                    "[Content_Types].xml" in names
                    and any(name.startswith("word/") for name in names)
                ):
                    return "DOCX"
        except zipfile.BadZipFile:
            return None

    return None


def validate_extension_matches_content(path: Path) -> str:
    """Ensure the filename extension matches the detected file content."""
    path = path.expanduser().resolve()
    extension = path.suffix.lower()

    expected = EXPECTED_FORMATS.get(extension)
    if expected is None:
        raise ValueError(
            "Unsupported file extension. "
            "MetaShield supports JPEG, PNG, PDF, and DOCX files."
        )

    detected = detect_file_format(path)
    if detected is None:
        raise ValueError(
            "Unsupported or unrecognized file signature. "
            "The file may be corrupted or not a supported format."
        )

    if expected != detected:
        raise ValueError(
            f"File extension '{extension}' does not match detected "
            f"content type '{detected}'."
        )

    return detected
