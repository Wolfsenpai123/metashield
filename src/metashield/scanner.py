from __future__ import annotations

from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET
import zipfile

import pikepdf
from PIL import ExifTags, Image

from metashield.format_validation import validate_extension_matches_content

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png"}
PDF_EXTENSIONS = {".pdf"}
DOCX_EXTENSIONS = {".docx"}
SUPPORTED_EXTENSIONS = IMAGE_EXTENSIONS | PDF_EXTENSIONS | DOCX_EXTENSIONS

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

INTERESTING_PDF_XMP_FIELDS = {
    "dc:title",
    "dc:creator",
    "dc:description",
    "dc:subject",
    "pdf:Keywords",
    "pdf:Producer",
    "xmp:CreatorTool",
    "xmp:CreateDate",
    "xmp:ModifyDate",
    "xmp:MetadataDate",
}

DOCX_CORE_FIELD_MAP = {
    "title": "Title",
    "subject": "Subject",
    "creator": "Creator",
    "keywords": "Keywords",
    "description": "Description",
    "lastModifiedBy": "LastModifiedBy",
    "revision": "Revision",
    "created": "Created",
    "modified": "Modified",
    "category": "Category",
    "contentStatus": "ContentStatus",
    "lastPrinted": "LastPrinted",
}

INTERESTING_DOCX_APP_FIELDS = {
    "Template",
    "Manager",
    "Company",
    "Application",
    "AppVersion",
    "LastPrinted",
}


def _safe_value(value: Any) -> str:
    if isinstance(value, bytes):
        return f"<binary data: {len(value)} bytes>"

    text = str(value)
    return text[:500] + "…" if len(text) > 500 else text


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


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

    with Image.open(path) as image:
        exif = image.getexif()

        exif_fields = {
            ExifTags.TAGS.get(tag_id, str(tag_id)): _safe_value(value)
            for tag_id, value in exif.items()
            if ExifTags.TAGS.get(tag_id, str(tag_id)) in INTERESTING_EXIF_TAGS
        }

        png_text: dict[str, str] = {}
        if image.format == "PNG":
            png_text = {
                key: _safe_value(value)
                for key, value in image.info.items()
                if key.lower() in {
                    "author",
                    "comment",
                    "description",
                    "software",
                    "source",
                    "title",
                }
            }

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
                "pdf_docinfo": {},
                "pdf_xmp": {},
                "docx_core": {},
                "docx_app": {},
                "docx_custom": {},
            },
        }


def scan_pdf(path: Path) -> dict[str, Any]:
    path = path.expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    try:
        with pikepdf.Pdf.open(path) as pdf:
            docinfo = {
                str(key).lstrip("/"): _safe_value(value)
                for key, value in pdf.docinfo.items()
            }

            xmp_fields: dict[str, str] = {}
            with pdf.open_metadata(
                set_pikepdf_as_editor=False,
                update_docinfo=False,
            ) as metadata:
                for key in INTERESTING_PDF_XMP_FIELDS:
                    if key in metadata:
                        xmp_fields[key] = _safe_value(metadata[key])

            return {
                "file": str(path),
                "format": "PDF",
                "technical": {
                    "size_bytes": path.stat().st_size,
                    "page_count": len(pdf.pages),
                    "pdf_version": pdf.pdf_version,
                    "encrypted": pdf.is_encrypted,
                },
                "metadata": {
                    "exif": {},
                    "gps": {},
                    "png_text": {},
                    "pdf_docinfo": docinfo,
                    "pdf_xmp": xmp_fields,
                    "docx_core": {},
                    "docx_app": {},
                    "docx_custom": {},
                },
            }

    except pikepdf.PasswordError as error:
        raise ValueError("Password-protected PDFs are not supported yet.") from error
    except pikepdf.PdfError as error:
        raise ValueError(f"Could not read PDF: {error}") from error


def _read_docx_xml(
    archive: zipfile.ZipFile,
    member_name: str,
) -> ET.Element | None:
    try:
        return ET.fromstring(archive.read(member_name))
    except KeyError:
        return None


def scan_docx(path: Path) -> dict[str, Any]:
    path = path.expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    core_fields: dict[str, str] = {}
    app_fields: dict[str, str] = {}
    custom_fields: dict[str, str] = {}

    try:
        with zipfile.ZipFile(path) as archive:
            core_root = _read_docx_xml(archive, "docProps/core.xml")
            if core_root is not None:
                for child in core_root:
                    value = (child.text or "").strip()
                    local_name = _local_name(child.tag)

                    if value and local_name in DOCX_CORE_FIELD_MAP:
                        core_fields[DOCX_CORE_FIELD_MAP[local_name]] = _safe_value(value)

            app_root = _read_docx_xml(archive, "docProps/app.xml")
            if app_root is not None:
                for child in app_root:
                    value = (child.text or "").strip()
                    local_name = _local_name(child.tag)

                    if value and local_name in INTERESTING_DOCX_APP_FIELDS:
                        app_fields[local_name] = _safe_value(value)

            custom_root = _read_docx_xml(archive, "docProps/custom.xml")
            if custom_root is not None:
                for property_node in custom_root:
                    name = property_node.attrib.get("name", "UnnamedProperty")
                    value = next(
                        (
                            (node.text or "").strip()
                            for node in property_node
                            if (node.text or "").strip()
                        ),
                        "",
                    )

                    if value:
                        custom_fields[name] = _safe_value(value)

            return {
                "file": str(path),
                "format": "DOCX",
                "technical": {
                    "size_bytes": path.stat().st_size,
                    "zip_entries": len(archive.namelist()),
                },
                "metadata": {
                    "exif": {},
                    "gps": {},
                    "png_text": {},
                    "pdf_docinfo": {},
                    "pdf_xmp": {},
                    "docx_core": core_fields,
                    "docx_app": app_fields,
                    "docx_custom": custom_fields,
                },
            }

    except zipfile.BadZipFile as error:
        raise ValueError("Could not read DOCX: invalid Office Open XML package.") from error


def scan_file(path: Path) -> dict[str, Any]:
    detected_format = validate_extension_matches_content(path)

    if detected_format in {"JPEG", "PNG"}:
        return scan_image(path)

    if detected_format == "PDF":
        return scan_pdf(path)

    if detected_format == "DOCX":
        return scan_docx(path)

    raise ValueError(
        "MetaShield currently supports JPEG, PNG, PDF, and DOCX files."
    )
