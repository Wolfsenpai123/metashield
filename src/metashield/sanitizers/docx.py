from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree as ET
import zipfile


CORE_XML = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties
    xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:dcterms="http://purl.org/dc/terms/"
    xmlns:dcmitype="http://purl.org/dc/dcmitype/"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>
"""

APP_XML = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"/>
"""


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _remove_custom_property_references(xml_data: bytes, *, is_relationships: bool) -> bytes:
    """Remove references to docProps/custom.xml from OOXML package metadata."""
    root = ET.fromstring(xml_data)

    for child in list(root):
        if is_relationships:
            relation_type = child.attrib.get("Type", "")
            target = child.attrib.get("Target", "")

            if (
                relation_type.endswith("/custom-properties")
                or target.replace("\\", "/") == "docProps/custom.xml"
            ):
                root.remove(child)
        else:
            part_name = child.attrib.get("PartName", "")

            if part_name == "/docProps/custom.xml":
                root.remove(child)

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def sanitize_docx(
    source: Path,
    output: Path | None = None,
    *,
    overwrite: bool = False,
) -> Path:
    """
    Create a DOCX copy with supported document-property metadata removed.

    This preserves document content and formatting files, but does not remove
    comments, tracked changes, hidden text, embedded objects, or external links.
    """
    source = source.expanduser().resolve()

    if not source.is_file():
        raise FileNotFoundError(f"File not found: {source}")

    if source.suffix.lower() != ".docx":
        raise ValueError("sanitize_docx supports DOCX files only.")

    if output is None:
        output = source.with_name(f"{source.stem}_clean.docx")
    else:
        output = output.expanduser().resolve()

    if output.exists() and not overwrite:
        raise FileExistsError(
            f"Output already exists: {output}. Use another path or --overwrite."
        )

    output.parent.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(source, "r") as archive:
            with zipfile.ZipFile(
                output,
                "w",
                compression=zipfile.ZIP_DEFLATED,
            ) as cleaned_archive:
                for info in archive.infolist():
                    name = info.filename

                    # Remove custom properties entirely.
                    if name == "docProps/custom.xml":
                        continue

                    data = archive.read(name)

                    if name == "docProps/core.xml":
                        data = CORE_XML

                    elif name == "docProps/app.xml":
                        data = APP_XML

                    elif name == "_rels/.rels":
                        data = _remove_custom_property_references(
                            data,
                            is_relationships=True,
                        )

                    elif name == "[Content_Types].xml":
                        data = _remove_custom_property_references(
                            data,
                            is_relationships=False,
                        )

                    cleaned_archive.writestr(info, data)

    except zipfile.BadZipFile as error:
        raise ValueError(
            "Could not sanitize DOCX: invalid Office Open XML package."
        ) from error

    return output
