"""
ShadowLock PDF Processor Module
-------------------------------
Handles PDF validation, unobtrusive footer watermark embedding, PDF metadata
tagging, and dual-channel (metadata + page text) fingerprint extraction using PyMuPDF.

LIMITATION NOTICE:
This module embeds a visible footer watermark and standard PDF metadata.
Both mechanisms can potentially be removed, cropped, masked, or edited using PDF
editing tools or by re-printing/rasterizing the document.
"""

import os
import re
try:
    import pymupdf as fitz  # PyMuPDF >= 1.24
except ImportError:  # pragma: no cover
    import fitz
from fingerprint import (
    DAMAGED_FINGERPRINT_REGEX,
    FINGERPRINT_REGEX,
    is_valid_fingerprint,
)

# Regex to strip any prior ShadowLock tag before rewriting metadata cleanly
_METADATA_FP_TAG_RE = re.compile(r"ShadowLock-FP=[A-Za-z0-9-]+;\s*")
_METADATA_DOC_TAG_RE = re.compile(r"ShadowLock-DOC=[A-Za-z0-9-]+;\s*")


def validate_pdf_file(file_path):
    """
    Validate that a file exists, starts with the %PDF- header, is not encrypted,
    and can be parsed by PyMuPDF with at least one page.

    Returns:
        tuple: (is_valid: bool, error_message: str | None, page_count: int)
    """
    if not os.path.isfile(file_path):
        return False, "Uploaded file could not be located on the server.", 0

    try:
        with open(file_path, "rb") as f:
            header = f.read(5)
        if header != b"%PDF-":
            return False, "Invalid file format: file does not have a valid PDF header.", 0
    except OSError:
        return False, "Unable to read the uploaded file.", 0

    try:
        with fitz.open(file_path) as doc:
            if doc.is_encrypted:
                return (
                    False,
                    "Password-protected or encrypted PDFs are not supported. Please upload an unlocked PDF.",
                    0,
                )
            page_count = doc.page_count
            if page_count < 1:
                return False, "The PDF contains zero pages.", 0
            # Touch first page text/rect to verify page tree integrity
            _ = doc[0].rect
            return True, None, page_count
    except Exception as exc:
        return False, f"Corrupted or unreadable PDF file: {exc}", 0


def embed_fingerprint_in_pdf(source_pdf_path, output_pdf_path, doc_code, fingerprint_id):
    """
    Create a personalized copy of `source_pdf_path` at `output_pdf_path` with:
      1. A small, readable footer watermark on every page:
         "CONFIDENTIAL | Document ID: <doc_code> | Fingerprint: <fingerprint_id>"
      2. The fingerprint embedded in PDF metadata (`keywords` and `subject`).

    The original PDF at `source_pdf_path` is never modified.
    """
    if not is_valid_fingerprint(fingerprint_id):
        raise ValueError(f"Invalid fingerprint format: {fingerprint_id}")

    watermark_text = f"CONFIDENTIAL | Document ID: {doc_code} | Fingerprint: {fingerprint_id}"

    with fitz.open(source_pdf_path) as doc:
        for page in doc:
            # Normalize content stream if page has unusual CTM transforms
            try:
                page.wrap_contents()
            except Exception:
                pass

            rect = page.rect
            margin_x = 24
            footer_height = 18
            bottom_offset = 6

            # Ensure textbox fits even on narrow or short pages
            if rect.width <= margin_x * 2 + 40:
                margin_x = 6
            if rect.height <= footer_height + bottom_offset + 10:
                footer_rect = fitz.Rect(margin_x, max(0, rect.height - 14), rect.width - margin_x, rect.height)
                font_size = 6.0
            else:
                footer_rect = fitz.Rect(
                    margin_x,
                    rect.height - footer_height - bottom_offset,
                    rect.width - margin_x,
                    rect.height - bottom_offset,
                )
                font_size = 7.5

            # Subtle slate-gray watermark so it stays unobtrusive yet legible
            inserted = page.insert_textbox(
                footer_rect,
                watermark_text,
                fontsize=font_size,
                fontname="helv",
                color=(0.38, 0.44, 0.52),
                align=fitz.TEXT_ALIGN_CENTER,
                overlay=True,
            )

            # Fallback to single-line insert_text if textbox overflowed (return < 0)
            if inserted < 0:
                page.insert_text(
                    fitz.Point(margin_x, rect.height - 8),
                    watermark_text,
                    fontsize=6.0,
                    fontname="helv",
                    color=(0.38, 0.44, 0.52),
                    overlay=True,
                )

        # Embed fingerprint in PDF metadata while preserving existing metadata fields
        meta = doc.metadata or {}
        existing_keywords = meta.get("keywords") or ""
        cleaned_keywords = _METADATA_DOC_TAG_RE.sub(
            "", _METADATA_FP_TAG_RE.sub("", existing_keywords)
        ).strip()

        shadowlock_meta = f"ShadowLock-FP={fingerprint_id}; ShadowLock-DOC={doc_code};"
        new_keywords = f"{shadowlock_meta} {cleaned_keywords}".strip() if cleaned_keywords else shadowlock_meta

        existing_subject = (meta.get("subject") or "").strip()
        if existing_subject and "ShadowLock" not in existing_subject:
            new_subject = f"{existing_subject} | ShadowLock Copy ({doc_code} / {fingerprint_id})"
        else:
            new_subject = f"ShadowLock Registered Copy | Document: {doc_code} | Fingerprint: {fingerprint_id}"

        doc.set_metadata(
            {
                "title": meta.get("title") or doc_code,
                "author": meta.get("author") or "ShadowLock Document Security System",
                "subject": new_subject,
                "keywords": new_keywords,
                "creator": meta.get("creator") or "ShadowLock",
                "producer": "ShadowLock PDF Fingerprinting Engine (PyMuPDF)",
            }
        )

        os.makedirs(os.path.dirname(output_pdf_path), exist_ok=True)
        doc.save(output_pdf_path, garbage=3, deflate=True)


def extract_fingerprint_from_pdf(pdf_path):
    """
    Inspect a suspected leaked PDF and attempt to extract a ShadowLock fingerprint
    from both PDF metadata and per-page text watermarks.

    Returns:
        dict with keys:
          - status: 'EXTRACTED' | 'UNCERTAIN' | 'NOT_FOUND'
          - fingerprint_id: str | None
          - source: 'metadata_and_watermark' | 'watermark_only' | 'metadata_only' | 'none'
          - details: str
          - page_count: int
    """
    is_valid, err_msg, page_count = validate_pdf_file(pdf_path)
    if not is_valid:
        return {
            "status": "UNCERTAIN",
            "fingerprint_id": None,
            "source": "none",
            "details": f"Could not inspect PDF reliably: {err_msg}",
            "page_count": 0,
        }

    meta_valid_fps = set()
    meta_damaged_fps = set()
    page_valid_fps = set()
    page_damaged_fps = set()
    watermark_marker_seen = False
    total_text_chars = 0

    try:
        with fitz.open(pdf_path) as doc:
            # 1. Inspect PDF metadata
            meta = doc.metadata or {}
            meta_blob = " ".join(
                str(meta.get(k) or "")
                for k in ("keywords", "subject", "title", "author", "creator", "producer")
            )
            meta_valid_fps.update(FINGERPRINT_REGEX.findall(meta_blob))
            for candidate in DAMAGED_FINGERPRINT_REGEX.findall(meta_blob):
                if not is_valid_fingerprint(candidate):
                    meta_damaged_fps.add(candidate)

            # 2. Inspect page text across all pages
            for page in doc:
                text = page.get_text("text") or ""
                total_text_chars += len(text.strip())

                if "CONFIDENTIAL | Document ID:" in text or "Fingerprint:" in text:
                    watermark_marker_seen = True

                page_valid_fps.update(FINGERPRINT_REGEX.findall(text))
                for candidate in DAMAGED_FINGERPRINT_REGEX.findall(text):
                    if not is_valid_fingerprint(candidate):
                        page_damaged_fps.add(candidate)
    except Exception as exc:
        return {
            "status": "UNCERTAIN",
            "fingerprint_id": None,
            "source": "none",
            "details": f"Error occurred during PDF text/metadata extraction: {exc}",
            "page_count": page_count,
        }

    all_valid = meta_valid_fps | page_valid_fps
    all_damaged = meta_damaged_fps | page_damaged_fps

    # Case 1: Multiple conflicting valid fingerprints detected
    if len(all_valid) > 1:
        found_list = ", ".join(sorted(all_valid))
        return {
            "status": "UNCERTAIN",
            "fingerprint_id": None,
            "source": "none",
            "details": (
                f"Conflicting fingerprints detected ({found_list}). "
                "Metadata and page watermarks do not agree or pages from multiple copies were combined."
            ),
            "page_count": page_count,
        }

    # Case 2: Exactly one valid fingerprint found
    if len(all_valid) == 1:
        fp = next(iter(all_valid))
        in_meta = fp in meta_valid_fps
        in_page = fp in page_valid_fps

        if in_meta and in_page:
            return {
                "status": "EXTRACTED",
                "fingerprint_id": fp,
                "source": "metadata_and_watermark",
                "details": f"Fingerprint {fp} consistently verified in both PDF metadata and page watermark text.",
                "page_count": page_count,
            }
        elif in_page:
            return {
                "status": "EXTRACTED",
                "fingerprint_id": fp,
                "source": "watermark_only",
                "details": (
                    f"Fingerprint {fp} extracted from page watermark text. "
                    "Note: ShadowLock PDF metadata tag was absent or stripped."
                ),
                "page_count": page_count,
            }
        else:
            return {
                "status": "EXTRACTED",
                "fingerprint_id": fp,
                "source": "metadata_only",
                "details": (
                    f"Fingerprint {fp} extracted from PDF metadata. "
                    "Note: Visible page watermark text was absent or removed."
                ),
                "page_count": page_count,
            }

    # Case 3: No complete valid fingerprint, but damaged/partial tokens or watermark shell detected
    if all_damaged or watermark_marker_seen:
        fragment_info = f" Detected fragment(s): {', '.join(sorted(all_damaged))}." if all_damaged else ""
        return {
            "status": "UNCERTAIN",
            "fingerprint_id": None,
            "source": "none",
            "details": (
                "A partial watermark marker or damaged/incomplete fingerprint pattern was detected, "
                f"preventing reliable extraction.{fragment_info}"
            ),
            "page_count": page_count,
        }

    # Case 4: PDF contains no extractable text at all (e.g., scanned/flattened image PDF)
    if total_text_chars == 0:
        return {
            "status": "UNCERTAIN",
            "fingerprint_id": None,
            "source": "none",
            "details": (
                "The PDF contains no extractable text layer (it may be scanned, flattened, or rasterized to images) "
                "and carries no ShadowLock metadata."
            ),
            "page_count": page_count,
        }

    # Case 5: Clean text-readable PDF with zero ShadowLock fingerprints
    return {
        "status": "NOT_FOUND",
        "fingerprint_id": None,
        "source": "none",
        "details": "No ShadowLock fingerprint was found in PDF metadata or page text.",
        "page_count": page_count,
    }
