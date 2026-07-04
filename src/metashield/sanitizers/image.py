from __future__ import annotations

from pathlib import Path

from PIL import Image

SUPPORTED_EXTENSIONS = {".jpg", ".jpeg", ".png"}


def sanitize_image(
    source: Path,
    output: Path | None = None,
    *,
    overwrite: bool = False,
) -> Path:
    """Create a clean copy without supported JPEG/PNG metadata."""
    source = source.expanduser().resolve()

    if not source.is_file():
        raise FileNotFoundError(f"File not found: {source}")

    if source.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError("MetaShield currently supports JPEG and PNG only.")

    if output is None:
        output = source.with_name(f"{source.stem}_clean{source.suffix}")
    else:
        output = output.expanduser().resolve()

    if output.exists() and not overwrite:
        raise FileExistsError(
            f"Output already exists: {output}. Use another path or --overwrite."
        )

    output.parent.mkdir(parents=True, exist_ok=True)

    with Image.open(source) as image:
        image.load()

        if image.format == "JPEG":
            if image.mode not in {"RGB", "L"}:
                clean = image.convert("RGB")
            else:
                clean = Image.frombytes(image.mode, image.size, image.tobytes())

            clean.save(output, format="JPEG", quality=95, optimize=True)

        elif image.format == "PNG":
            if image.mode == "P":
                clean = image.convert("RGBA")
            else:
                clean = Image.frombytes(image.mode, image.size, image.tobytes())

            clean.save(output, format="PNG", optimize=True)

        else:
            raise ValueError(
                f"Unsupported image format: {image.format}. Only JPEG and PNG are supported."
            )

    return output
