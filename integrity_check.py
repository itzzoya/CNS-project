"""
ShadowLock SHA-256 Integrity Verification Module
------------------------------------------------
Provides cryptographic hash calculation and verification to detect
modifications to registered original documents and distributed copies.

IMPORTANT:
- SHA-256 is a cryptographic hash function, NOT encryption and NOT a digital signature.
- SHA-256 hashes are used solely for file integrity verification, never as recipient fingerprints.
- A hash mismatch indicates that the file bytes differ from the stored reference hash;
  it does not by itself prove malicious modification (e.g., re-saving or format conversion also changes bytes).
"""

import hashlib
import secrets
from database import log_audit, utc_now_str

CHUNK_SIZE = 65536  # 64 KB chunks to avoid loading large files into memory


def calculate_sha256(file_path, chunk_size=CHUNK_SIZE):
    """
    Calculate the SHA-256 hexadecimal digest of a file by reading it in chunks.

    Args:
        file_path (str): Path to the file to hash.
        chunk_size (int): Number of bytes read per chunk (default 64 KB).

    Returns:
        str: Lowercase 64-character SHA-256 hex digest.
    """
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


def compare_hashes(reference_hash, calculated_hash):
    """
    Safely compare two SHA-256 hex digests (case-insensitive).
    Returns True if identical, False otherwise.
    """
    if not reference_hash or not calculated_hash:
        return False
    return secrets.compare_digest(
        reference_hash.strip().lower(),
        calculated_hash.strip().lower(),
    )


def verify_file_integrity(
    conn,
    file_path,
    uploaded_filename,
    reference_hash,
    document_id=None,
    copy_id=None,
):
    """
    Verify a PDF file against a stored reference SHA-256 hash, store the
    verification outcome in `integrity_checks`, and record audit logs.

    Returns:
        dict: Verification record details including status ('MATCH' or 'MISMATCH').
    """
    calculated_hash = calculate_sha256(file_path)
    is_match = compare_hashes(reference_hash, calculated_hash)
    result = "MATCH" if is_match else "MISMATCH"
    checked_at = utc_now_str()

    cursor = conn.execute(
        """
        INSERT INTO integrity_checks (
            document_id, copy_id, filename, reference_hash,
            calculated_hash, result, checked_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            document_id,
            copy_id,
            uploaded_filename,
            reference_hash.strip().lower(),
            calculated_hash,
            result,
            checked_at,
        ),
    )
    check_id = cursor.lastrowid

    target_label = (
        f"copy ID {copy_id}" if copy_id is not None
        else (f"document ID {document_id}" if document_id is not None else "custom reference")
    )

    log_audit(
        conn,
        "Integrity Verification Performed",
        f"Verified '{uploaded_filename}' against {target_label}: Result = {result}.",
        document_id=document_id,
        copy_id=copy_id,
    )

    if not is_match:
        log_audit(
            conn,
            "Integrity Mismatch Detected",
            (
                f"SHA-256 mismatch for '{uploaded_filename}' against {target_label}. "
                f"Expected {reference_hash[:16]}..., got {calculated_hash[:16]}..."
            ),
            document_id=document_id,
            copy_id=copy_id,
        )

    return {
        "check_id": check_id,
        "filename": uploaded_filename,
        "reference_hash": reference_hash.strip().lower(),
        "calculated_hash": calculated_hash,
        "result": result,
        "checked_at": checked_at,
        "document_id": document_id,
        "copy_id": copy_id,
    }
