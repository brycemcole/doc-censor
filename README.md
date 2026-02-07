# doc-censor

Strip personally identifiable information from PDF documents.

Detects and redacts SSNs (all common formats including space-separated), dates of birth, phone numbers, email addresses, physical addresses, credit card numbers, driver's license numbers, and passport numbers. Handles IRS tax form fields (1040, W-2) by field name. Strips PDF metadata, bookmarks, and embedded scripts.

Includes a forensic verification mode that scans every layer of the output PDF -- rendered text, form fields, annotations, metadata, bookmarks, and raw object streams -- to confirm nothing leaked through. This is the same data an AI tool or text extractor would read.

## Install

```
pip install -r requirements.txt
```

Requires Python 3.10+.

## Usage

Censor a PDF:

```
python censor.py tax_return.pdf
```

Writes `tax_return_censored.pdf` alongside the original, strips metadata, and automatically runs a verification scan on the output. Use `-o` for a custom output path:

```
python censor.py tax_return.pdf -o clean.pdf
```

### Verify an already-censored PDF

```
python censor.py --verify document.pdf
```

Scans all six layers of the PDF for residual PII. Exits 0 if clean, 1 if anything is found. Run this before sharing a document or uploading it to an AI tool.

### Inspect fields before censoring

```
python censor.py --inspect tax_return.pdf
```

Prints every form field with its masked value and what action the tool would take. Useful for checking that field classification rules are correct before committing to a redaction.

### Text-only output

```
python censor.py --text-only tax_return.pdf
```

Dumps censored text to stdout instead of producing a PDF.

## Flags

| Flag | Description |
|------|-------------|
| `-o PATH` | Output file path |
| `--verify` | Deep-scan a PDF for residual PII across all layers |
| `--inspect` | Preview field classifications and masked values |
| `--text-only` | Print censored text to stdout |
| `--keep-metadata` | Don't strip PDF metadata |
| `--skip-verify` | Skip automatic post-censor verification |

## What gets censored

**Pattern-based detection** (works on any PDF):

- Social Security / Tax ID numbers -- dashes, spaces, dots, en/em-dashes, no separators, per-digit spacing
- Dates of birth -- only plausible DOBs, not future dates or filing deadlines (see below)
- Phone numbers (US formats)
- Email addresses
- Credit card numbers
- Driver's license numbers
- Passport numbers
- Street addresses and full mailing addresses

**Field-name detection** (IRS forms):

- SSN, TIN, EIN, ITIN fields
- Name fields (filer, spouse, dependents)
- Address fields
- Routing and account numbers

**Metadata stripping:**

- /Info dictionary (author, title, subject, keywords)
- XMP metadata stream
- Bookmarks / outlines
- Embedded JavaScript and embedded files

## Date filtering

Not every date in a document is a date of birth. The tool validates each date match against the current system date:

- Future dates are ignored (filing deadlines, due dates)
- Dates implying an age over 125 are ignored (historical references, tax period boundaries)
- Invalid calendar dates (Feb 30, etc.) are ignored

This prevents over-censoring administrative dates while still catching real DOBs.

## How verification works

The `--verify` flag scans six layers:

1. **Rendered text** -- extracts visible text from every page
2. **Form fields** -- checks the underlying value of every text widget
3. **Annotations** -- scans comment and markup content
4. **Metadata** -- checks /Info and XMP streams
5. **Bookmarks** -- walks the outline tree
6. **Raw objects** -- decodes every PDF object stream and scans for patterns

This catches data that survives visual redaction. It's the same data an AI tool or `pdftotext` would extract.

## Dependencies

- [PyMuPDF](https://pymupdf.readthedocs.io/) -- PDF text extraction and visual redaction
- [pikepdf](https://pikepdf.readthedocs.io/) -- low-level PDF object manipulation and metadata stripping

## Limitations

- Image-based PII (scanned documents without an OCR text layer) is not detected.
- Address detection uses US street suffix patterns and won't catch non-US formats.
- IRS field rules are based on 1040 field naming. Other forms may need rules added to the field ID lists in the source.
- The SSN pattern can false-positive on 9-digit numbers that aren't SSNs. For a censoring tool, this is the right trade-off.
