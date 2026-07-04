from __future__ import annotations

from pathlib import Path

import pikepdf


def sanitize_pdf(
    source: Path,
    output: Path | None = None,
    *,
    overwrite: bool = False,
) -> Path:
    """Create a PDF copy without XMP and DocumentInfo metadata."""
    source = source.expanduser().resolve()

    if not source.is_file():
        raise FileNotFoundError(f"File not found: {source}")

    if source.suffix.lower() != ".pdf":
        raise ValueError("sanitize_pdf supports PDF files only.")

    if output is None:
        output = source.with_name(f"{source.stem}_clean.pdf")
    else:
        output = output.expanduser().resolve()

    if output.exists() and not overwrite:
        raise FileExistsError(
            f"Output already exists: {output}. Use another path or --overwrite."
        )

    output.parent.mkdir(parents=True, exist_ok=True)

    try:
        with pikepdf.Pdf.open(source) as pdf:
            if "/Metadata" in pdf.Root:
                del pdf.Root.Metadata

            del pdf.docinfo

            pdf.save(output, fix_metadata_version=False)

    except pikepdf.PasswordError as error:
        raise ValueError(
            "Password-protected PDFs are not supported yet."
        ) from error
    except pikepdf.PdfError as error:
        raise ValueError(f"Could not sanitize PDF: {error}") from error

    return output
