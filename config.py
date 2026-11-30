"""
ShadowLock Configuration Module
-------------------------------
Centralizes filesystem paths, upload limits, Flask settings,
and fingerprint formatting constants.
"""

import os
import secrets


class Config:
    """Application configuration settings for ShadowLock."""

    APP_NAME = "ShadowLock"
    APP_SUBTITLE = "Cryptography-Based Digital Fingerprinting and Data Leak Investigation System"
    APP_VERSION = "1.0.0"

    # Base directory of the ShadowLock project
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))

    # Persistent data root: override via SHADOWLOCK_DATA_DIR (e.g. a Render Persistent Disk)
    DATA_DIR = os.path.abspath(os.environ.get("SHADOWLOCK_DATA_DIR") or BASE_DIR)

    # Persistent storage directories (kept outside static/ for security)
    DATABASE_DIR = os.path.join(DATA_DIR, "database")
    DATABASE_PATH = os.path.join(DATABASE_DIR, "shadowlock.db")

    UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
    GENERATED_COPIES_FOLDER = os.path.join(DATA_DIR, "generated_copies")
    INVESTIGATION_UPLOADS_FOLDER = os.path.join(DATA_DIR, "investigation_uploads")

    # Upload restrictions
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max upload size
    ALLOWED_EXTENSIONS = {"pdf"}

    # Flask secret key: read from environment or persist a local runtime key
    # inside the database directory so sessions survive restarts locally.
    SECRET_KEY = os.environ.get("SHADOWLOCK_SECRET_KEY")
    if not SECRET_KEY:
        _secret_file = os.path.join(DATABASE_DIR, ".flask_secret")
        os.makedirs(DATABASE_DIR, exist_ok=True)
        if os.path.exists(_secret_file):
            with open(_secret_file, "r", encoding="utf-8") as f:
                SECRET_KEY = f.read().strip()
        else:
            SECRET_KEY = secrets.token_hex(32)
            with open(_secret_file, "w", encoding="utf-8") as f:
                f.write(SECRET_KEY)

    # Session cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = (
        os.environ.get(
            "SHADOWLOCK_SESSION_COOKIE_SECURE",
            os.environ.get("RENDER", ""),
        ).lower()
        in ("1", "true", "yes")
    )

    # Fingerprint & code prefixes
    FINGERPRINT_PREFIX = "FP"
    DOCUMENT_CODE_PREFIX = "DOC"
    COPY_CODE_PREFIX = "CPY"
    INVESTIGATION_CODE_PREFIX = "INV"

    # Initial bootstrap administrator credentials (override via environment variables)
    DEFAULT_ADMIN_NAME = os.environ.get("SHADOWLOCK_ADMIN_NAME", "System Administrator")
    DEFAULT_ADMIN_EMAIL = os.environ.get("SHADOWLOCK_ADMIN_EMAIL", "admin@shadowlock.local")
    DEFAULT_ADMIN_PASSWORD = os.environ.get("SHADOWLOCK_ADMIN_PASSWORD", "Admin@123")

    @classmethod
    def ensure_directories(cls):
        """Create required application storage directories if they do not exist."""
        for folder in (
            cls.DATABASE_DIR,
            cls.UPLOAD_FOLDER,
            cls.GENERATED_COPIES_FOLDER,
            cls.INVESTIGATION_UPLOADS_FOLDER,
        ):
            os.makedirs(folder, exist_ok=True)
