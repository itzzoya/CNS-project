"""
ShadowLock Digital Fingerprint Generator Module
-----------------------------------------------
Generates cryptographically random, human-readable recipient fingerprint IDs
using Python's `secrets` module.

IMPORTANT:
- Fingerprints are NOT derived from SHA-256 document hashes.
- No asymmetric keys or digital signatures are used.
- Every generated fingerprint is checked against SQLite to guarantee uniqueness.
"""

import re
import secrets

# Strict format: FP-XXXX-XXXX where X is uppercase hexadecimal [0-9A-F]
FINGERPRINT_REGEX = re.compile(r"\bFP-[0-9A-F]{4}-[0-9A-F]{4}\b")
STRICT_FINGERPRINT_PATTERN = re.compile(r"^FP-[0-9A-F]{4}-[0-9A-F]{4}$")

# Looser pattern to detect damaged, truncated, or altered fingerprint fragments
DAMAGED_FINGERPRINT_REGEX = re.compile(r"\bFP-[0-9A-Za-z-]{1,20}\b")


def generate_candidate_fingerprint():
    """
    Generate a random fingerprint ID in the format FP-XXXX-XXXX
    using Python's cryptographically secure `secrets` module.
    """
    raw_hex = secrets.token_hex(4).upper()  # 8 uppercase hex chars (32 bits CSPRNG)
    return f"FP-{raw_hex[:4]}-{raw_hex[4:]}"


def is_valid_fingerprint(fingerprint_id):
    """Return True if the given string matches the exact FP-XXXX-XXXX format."""
    if not fingerprint_id or not isinstance(fingerprint_id, str):
        return False
    return bool(STRICT_FINGERPRINT_PATTERN.match(fingerprint_id.strip()))


def generate_unique_fingerprint(conn, max_attempts=25):
    """
    Generate a unique fingerprint ID that does not already exist in `document_copies`.
    Raises RuntimeError if a collision cannot be resolved within `max_attempts`.
    """
    for _ in range(max_attempts):
        candidate = generate_candidate_fingerprint()
        exists = conn.execute(
            "SELECT 1 FROM document_copies WHERE fingerprint_id = ?",
            (candidate,),
        ).fetchone()
        if not exists:
            return candidate
    raise RuntimeError("Failed to generate a unique fingerprint ID after maximum attempts.")
