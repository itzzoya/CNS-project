"""
ShadowLock Leak Investigation Module
------------------------------------
Coordinates forensic inspection of suspected leaked PDF documents:
  1. Extracts fingerprint ID via PDF metadata and watermark text.
  2. Queries registered copies in SQLite.
  3. Classifies outcome as MATCH FOUND, UNCERTAIN, or NO RELIABLE MATCH.
  4. Persists investigation records and audit trail entries.

IMPORTANT:
A fingerprint match identifies the registered document copy, NOT conclusively
the person responsible for the leak. Another party may have accessed, copied,
or forwarded that recipient's document copy.
"""

from database import log_audit, utc_now_str
from pdf_processor import extract_fingerprint_from_pdf


def investigate_leaked_pdf(conn, pdf_path, uploaded_filename):
    """
    Run a full fingerprint extraction and database lookup on a suspected leaked PDF.

    Returns:
        dict: Complete investigation report including outcome, matched copy details (if any),
              extraction notes, and database IDs.
    """
    extraction = extract_fingerprint_from_pdf(pdf_path)
    extracted_fp = extraction["fingerprint_id"]
    extraction_status = extraction["status"]
    created_at = utc_now_str()

    matched_row = None
    matched_copy_id = None
    matched_doc_id = None

    if extraction_status == "EXTRACTED" and extracted_fp:
        matched_row = conn.execute(
            """
            SELECT
                dc.id AS copy_id,
                dc.copy_code,
                dc.fingerprint_id,
                dc.copy_filename,
                dc.copy_hash,
                dc.created_at AS copy_created_at,
                d.id AS document_id,
                d.doc_code,
                d.title AS document_title,
                d.original_filename,
                d.original_hash,
                r.id AS recipient_id,
                r.name AS recipient_name,
                r.email AS recipient_email
            FROM document_copies dc
            JOIN documents d ON d.id = dc.document_id
            JOIN recipients r ON r.id = dc.recipient_id
            WHERE dc.fingerprint_id = ?
            """,
            (extracted_fp,),
        ).fetchone()

        if matched_row:
            result = "MATCH FOUND"
            matched_copy_id = matched_row["copy_id"]
            matched_doc_id = matched_row["document_id"]
            details = (
                f"{extraction['details']} Matched registered copy {matched_row['copy_code']} "
                f"assigned to {matched_row['recipient_name']} ({matched_row['recipient_email']}) "
                f"for document '{matched_row['document_title']}' ({matched_row['doc_code']})."
            )
        else:
            result = "NO RELIABLE MATCH"
            details = (
                f"{extraction['details']} However, fingerprint {extracted_fp} does not match "
                "any registered document copy in the ShadowLock database."
            )
    elif extraction_status == "UNCERTAIN":
        result = "UNCERTAIN"
        details = extraction["details"]
    else:
        result = "NO RELIABLE MATCH"
        details = extraction["details"]

    # Insert investigation record and assign readable code INV-XXXX
    cursor = conn.execute(
        """
        INSERT INTO investigations (
            uploaded_filename, extracted_fingerprint, matched_copy_id,
            result, investigation_details, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (uploaded_filename, extracted_fp, matched_copy_id, result, details, created_at),
    )
    inv_id = cursor.lastrowid
    inv_code = f"INV-{inv_id:04d}"
    conn.execute(
        "UPDATE investigations SET investigation_code = ? WHERE id = ?",
        (inv_code, inv_id),
    )

    # Audit logging
    log_audit(
        conn,
        "Leak Investigation Performed",
        f"Investigated suspected file '{uploaded_filename}' ({inv_code}): Outcome = {result}.",
        document_id=matched_doc_id,
        copy_id=matched_copy_id,
    )

    if result == "MATCH FOUND":
        log_audit(
            conn,
            "Investigation Match Found",
            (
                f"{inv_code}: Extracted {extracted_fp} from '{uploaded_filename}', matching "
                f"{matched_row['copy_code']} ({matched_row['recipient_email']})."
            ),
            document_id=matched_doc_id,
            copy_id=matched_copy_id,
        )
    elif result == "UNCERTAIN":
        log_audit(
            conn,
            "Investigation Result Uncertain",
            f"{inv_code}: Could not reliably extract a valid fingerprint from '{uploaded_filename}'.",
        )
    else:
        log_audit(
            conn,
            "No Reliable Match Found",
            f"{inv_code}: No registered fingerprint matched for '{uploaded_filename}'.",
        )

    return {
        "investigation_id": inv_id,
        "investigation_code": inv_code,
        "uploaded_filename": uploaded_filename,
        "extracted_fingerprint": extracted_fp,
        "extraction_source": extraction["source"],
        "result": result,
        "investigation_details": details,
        "created_at": created_at,
        "matched_copy": dict(matched_row) if matched_row else None,
    }
