# MetaShield

**MetaShield** is a privacy-aware metadata risk scanner and sanitizer for files shared outside an organisation.

It detects supported privacy-sensitive metadata, assigns a risk level, creates sanitized copies without modifying the original file by default, and verifies the result after sanitization.

## Supported Formats

| Format     | Scan | Sanitize | Verify |
| ---------- | :--: | :------: | :----: |
| JPEG / JPG |  Yes |    Yes   |   Yes  |
| PNG        |  Yes |    Yes   |   Yes  |
| PDF        |  Yes |    Yes   |   Yes  |
| DOCX       |  Yes |    Yes   |   Yes  |

## Core Features

* Scan supported metadata from images, PDFs, and DOCX documents.
* Identify privacy risks such as GPS data, authorship, document titles, timestamps, software information, templates, and internal context.
* Assign `NONE`, `LOW`, `MEDIUM`, or `HIGH` privacy-risk levels.
* Create sanitized copies while preserving the original file by default.
* Verify sanitized output after processing.
* Batch-scan folders and export privacy-safe JSON reports.
* Redact metadata values from reports by default.
* Validate file signatures to detect extension spoofing, such as a JPEG renamed to `.pdf`.
* Run automated tests through GitHub Actions on Python 3.11 and 3.12.

## Installation

```bash
git clone https://github.com/Wolfsenpai123/metashield.git
cd metashield

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -e ".[dev]"
```

## Usage

Scan a file:

```bash
metashield scan document.pdf
```

Scan with JSON output:

```bash
metashield scan document.docx --json
```

Create a sanitized copy:

```bash
metashield sanitize document.docx \
  --output document_clean.docx
```

Verify a sanitized file:

```bash
metashield verify document_clean.docx
```

Batch-scan a folder and create a privacy-safe report:

```bash
metashield batch ./documents \
  --output reports/metadata_report.json
```

Include metadata values in a local report only:

```bash
metashield batch ./documents \
  --output reports/private_report.json \
  --include-values
```

## Example Output

```text
File: internal_report.docx
Format: DOCX
Package entries: 17
Risk: HIGH (100/100)

DOCX.Core.Creator        MEDIUM  May reveal author identity
DOCX.Core.Title          MEDIUM  May reveal document context
DOCX.Core.LastModifiedBy MEDIUM  May reveal editing history
DOCX.App.Template        MEDIUM  May reveal template information
```

After sanitization:

```text
Risk before: HIGH (100/100)
Risk after:  NONE (0/100)
PASS: No supported privacy-sensitive metadata was detected.
```

## Security Design

MetaShield does not trust a filename extension alone.

For example, a JPEG renamed from `.jpg` to `.pdf` is rejected because the file signature does not match the claimed PDF extension.

Batch reports redact detected metadata values by default to reduce the chance of leaking sensitive details through the report itself.

## Current Limitations

MetaShield removes supported document-property metadata only.

It does **not** currently remove:

* DOCX comments or tracked changes
* Hidden text
* Embedded files or objects
* External links
* PDF annotations
* Metadata from password-protected PDFs
* All possible proprietary metadata fields

The tool should be used as a privacy-hygiene layer, not as a guarantee that every possible sensitive artifact has been removed.

## Testing

Run the test suite locally:

```bash
pytest -q
```

## Project Status

Active development. Planned improvements include richer DOCX inspection, HTML reports, policy profiles, and improved metadata-risk rules.

## Author

Phan Thien Quang
