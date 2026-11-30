"""
ShadowLock SQLite Database Module (RBAC Edition)
------------------------------------------------
Manages SQLite connections, schema initialization (including users & roles),
parameterized queries, audit log persistence, and dashboard/portal queries.
"""

import sqlite3
from datetime import datetime, timezone
from contextlib import contextmanager
from werkzeug.security import check_password_hash, generate_password_hash
from config import Config


def utc_now_str():
    """Return current UTC timestamp formatted as YYYY-MM-DD HH:MM:SS UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def get_connection(db_path=None):
    """Create a SQLite connection with Row factory and foreign keys enabled."""
    target_path = db_path or Config.DATABASE_PATH
    conn = sqlite3.connect(target_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session(db_path=None):
    """Context manager that commits on success and rolls back on exception."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path=None):
    """Initialize all ShadowLock SQLite tables, constraints, indexes, and default admin."""
    Config.ensure_directories()
    with db_session(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_code TEXT UNIQUE,
                title TEXT NOT NULL,
                description TEXT DEFAULT '',
                original_filename TEXT NOT NULL,
                stored_filename TEXT NOT NULL UNIQUE,
                file_size INTEGER NOT NULL DEFAULT 0,
                original_hash TEXT NOT NULL,
                uploaded_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS recipients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'recipient')),
                recipient_id INTEGER,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                FOREIGN KEY (recipient_id) REFERENCES recipients(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS document_copies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                copy_code TEXT UNIQUE,
                document_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                fingerprint_id TEXT NOT NULL UNIQUE,
                copy_filename TEXT NOT NULL UNIQUE,
                copy_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
                FOREIGN KEY (recipient_id) REFERENCES recipients(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_code TEXT UNIQUE,
                uploaded_filename TEXT NOT NULL,
                extracted_fingerprint TEXT,
                matched_copy_id INTEGER,
                result TEXT NOT NULL,
                investigation_details TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (matched_copy_id) REFERENCES document_copies(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS integrity_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id INTEGER,
                copy_id INTEGER,
                filename TEXT NOT NULL,
                reference_hash TEXT NOT NULL,
                calculated_hash TEXT NOT NULL,
                result TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE SET NULL,
                FOREIGN KEY (copy_id) REFERENCES document_copies(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                document_id INTEGER,
                copy_id INTEGER,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE SET NULL,
                FOREIGN KEY (copy_id) REFERENCES document_copies(id) ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
            CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
            CREATE INDEX IF NOT EXISTS idx_copies_fingerprint ON document_copies(fingerprint_id);
            CREATE INDEX IF NOT EXISTS idx_copies_document ON document_copies(document_id);
            CREATE INDEX IF NOT EXISTS idx_copies_recipient ON document_copies(recipient_id);
            CREATE INDEX IF NOT EXISTS idx_investigations_result ON investigations(result);
            CREATE INDEX IF NOT EXISTS idx_integrity_result ON integrity_checks(result);
            CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
            """
        )
        ensure_default_admin(conn)


def log_audit(conn, action, details, document_id=None, copy_id=None):
    """Insert an audit trail record using an existing database connection."""
    conn.execute(
        """
        INSERT INTO audit_logs (action, details, document_id, copy_id, timestamp)
        VALUES (?, ?, ?, ?, ?)
        """,
        (action, details, document_id, copy_id, utc_now_str()),
    )


def get_or_create_recipient(conn, name, email):
    """
    Retrieve an existing recipient by normalized email or register a new one.
    Returns (recipient_id, is_new).
    """
    normalized_email = email.strip().lower()
    clean_name = name.strip()

    row = conn.execute(
        "SELECT id, name FROM recipients WHERE LOWER(email) = ?",
        (normalized_email,),
    ).fetchone()

    if row:
        if clean_name and row["name"] != clean_name:
            conn.execute(
                "UPDATE recipients SET name = ? WHERE id = ?",
                (clean_name, row["id"]),
            )
        return row["id"], False

    cursor = conn.execute(
        "INSERT INTO recipients (name, email, created_at) VALUES (?, ?, ?)",
        (clean_name, normalized_email, utc_now_str()),
    )
    recipient_id = cursor.lastrowid
    log_audit(
        conn,
        "Recipient Registered",
        f"Registered recipient '{clean_name}' ({normalized_email}).",
    )
    return recipient_id, True


def ensure_default_admin(conn):
    """Create the initial administrator user if no admin exists yet."""
    admin_count = conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin'"
    ).fetchone()[0]
    if admin_count > 0:
        return

    email = Config.DEFAULT_ADMIN_EMAIL.strip().lower()
    existing = conn.execute(
        "SELECT id FROM users WHERE LOWER(email) = ?", (email,)
    ).fetchone()
    if existing:
        return

    pw_hash = generate_password_hash(Config.DEFAULT_ADMIN_PASSWORD)
    conn.execute(
        """
        INSERT INTO users (name, email, password_hash, role, recipient_id, is_active, created_at)
        VALUES (?, ?, ?, 'admin', NULL, 1, ?)
        """,
        (Config.DEFAULT_ADMIN_NAME, email, pw_hash, utc_now_str()),
    )
    log_audit(
        conn,
        "User Registered",
        f"Initialized default admin account ({email}).",
    )


def create_user(conn, name, email, password, role="recipient"):
    """
    Create an admin or recipient portal user with a salted password hash.
    For recipient users, automatically links or creates a `recipients` record.
    Returns the newly created user row as a dict.
    """
    normalized_email = email.strip().lower()
    clean_name = name.strip()
    if role not in ("admin", "recipient"):
        raise ValueError("Invalid role. Must be 'admin' or 'recipient'.")

    existing = conn.execute(
        "SELECT id FROM users WHERE LOWER(email) = ?",
        (normalized_email,),
    ).fetchone()
    if existing:
        raise ValueError(f"An account with email '{normalized_email}' already exists.")

    recipient_id = None
    if role == "recipient":
        recipient_id, _ = get_or_create_recipient(conn, clean_name, normalized_email)

    pw_hash = generate_password_hash(password)
    created_at = utc_now_str()
    cursor = conn.execute(
        """
        INSERT INTO users (name, email, password_hash, role, recipient_id, is_active, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?)
        """,
        (clean_name, normalized_email, pw_hash, role, recipient_id, created_at),
    )
    user_id = cursor.lastrowid
    log_audit(
        conn,
        "User Registered",
        f"Created {role} account for '{clean_name}' ({normalized_email}).",
    )
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return dict(row)


def authenticate_user(conn, email, password):
    """
    Verify user credentials against stored password hash and active status.
    Returns (user_dict, None) on success or (None, error_message) on failure.
    """
    normalized_email = (email or "").strip().lower()
    user = conn.execute(
        "SELECT * FROM users WHERE LOWER(email) = ?",
        (normalized_email,),
    ).fetchone()

    if not user or not check_password_hash(user["password_hash"], password or ""):
        return None, "Invalid email address or password."

    if not user["is_active"]:
        return None, "This account has been deactivated by an administrator."

    # Ensure recipient user is linked to their recipient record if created earlier/later
    user_dict = dict(user)
    if user_dict["role"] == "recipient" and user_dict["recipient_id"] is None:
        rec = conn.execute(
            "SELECT id FROM recipients WHERE LOWER(email) = ?",
            (normalized_email,),
        ).fetchone()
        if rec:
            conn.execute(
                "UPDATE users SET recipient_id = ? WHERE id = ?",
                (rec["id"], user_dict["id"]),
            )
            user_dict["recipient_id"] = rec["id"]

    return user_dict, None


def get_dashboard_stats(conn):
    """Query real-time summary statistics and recent activity from SQLite."""
    stats = {
        "total_documents": conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0],
        "total_copies": conn.execute("SELECT COUNT(*) FROM document_copies").fetchone()[0],
        "total_recipients": conn.execute("SELECT COUNT(*) FROM recipients").fetchone()[0],
        "total_investigations": conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0],
        "successful_matches": conn.execute(
            "SELECT COUNT(*) FROM investigations WHERE result = 'MATCH FOUND'"
        ).fetchone()[0],
        "integrity_failures": conn.execute(
            "SELECT COUNT(*) FROM integrity_checks WHERE result = 'MISMATCH'"
        ).fetchone()[0],
        "integrity_passes": conn.execute(
            "SELECT COUNT(*) FROM integrity_checks WHERE result = 'MATCH'"
        ).fetchone()[0],
        "uncertain_investigations": conn.execute(
            "SELECT COUNT(*) FROM investigations WHERE result = 'UNCERTAIN'"
        ).fetchone()[0],
        "no_match_investigations": conn.execute(
            "SELECT COUNT(*) FROM investigations WHERE result = 'NO RELIABLE MATCH'"
        ).fetchone()[0],
    }

    recent_documents = conn.execute(
        """
        SELECT d.*, COUNT(dc.id) AS copy_count
        FROM documents d
        LEFT JOIN document_copies dc ON dc.document_id = d.id
        GROUP BY d.id
        ORDER BY d.id DESC
        LIMIT 5
        """
    ).fetchall()

    recent_copies = conn.execute(
        """
        SELECT dc.*, d.title AS document_title, d.doc_code, r.name AS recipient_name, r.email AS recipient_email
        FROM document_copies dc
        JOIN documents d ON d.id = dc.document_id
        JOIN recipients r ON r.id = dc.recipient_id
        ORDER BY dc.id DESC
        LIMIT 5
        """
    ).fetchall()

    recent_investigations = conn.execute(
        """
        SELECT i.*, dc.fingerprint_id AS matched_fingerprint, dc.copy_code,
               r.name AS recipient_name, d.title AS document_title
        FROM investigations i
        LEFT JOIN document_copies dc ON dc.id = i.matched_copy_id
        LEFT JOIN recipients r ON r.id = dc.recipient_id
        LEFT JOIN documents d ON d.id = dc.document_id
        ORDER BY i.id DESC
        LIMIT 5
        """
    ).fetchall()

    recent_integrity_checks = conn.execute(
        """
        SELECT ic.*, d.title AS document_title, d.doc_code, dc.copy_code
        FROM integrity_checks ic
        LEFT JOIN documents d ON d.id = ic.document_id
        LEFT JOIN document_copies dc ON dc.id = ic.copy_id
        ORDER BY ic.id DESC
        LIMIT 5
        """
    ).fetchall()

    doc_distribution = conn.execute(
        """
        SELECT COALESCE(d.doc_code, 'DOC-' || d.id) AS doc_code, d.title, COUNT(dc.id) AS copy_count
        FROM documents d
        LEFT JOIN document_copies dc ON dc.document_id = d.id
        GROUP BY d.id
        ORDER BY copy_count DESC, d.id DESC
        LIMIT 8
        """
    ).fetchall()

    return {
        "stats": stats,
        "recent_documents": recent_documents,
        "recent_copies": recent_copies,
        "recent_investigations": recent_investigations,
        "recent_integrity_checks": recent_integrity_checks,
        "doc_distribution": doc_distribution,
    }


def get_recipient_portal_data(conn, recipient_id, query=""):
    """Fetch only the copies and integrity checks belonging to a specific recipient."""
    if not recipient_id:
        return {"copies": [], "integrity_checks": []}

    sql = """
        SELECT dc.*, d.title AS document_title, d.description AS document_description,
               d.doc_code, d.original_filename
        FROM document_copies dc
        JOIN documents d ON d.id = dc.document_id
        WHERE dc.recipient_id = ?
    """
    params = [recipient_id]
    if query:
        like_q = f"%{query}%"
        sql += " AND (dc.copy_code LIKE ? OR dc.fingerprint_id LIKE ? OR d.title LIKE ? OR d.doc_code LIKE ?)"
        params.extend([like_q, like_q, like_q, like_q])
    sql += " ORDER BY dc.id DESC"

    copies = conn.execute(sql, params).fetchall()

    integrity_checks = conn.execute(
        """
        SELECT ic.*, dc.copy_code, dc.fingerprint_id, d.doc_code, d.title AS document_title
        FROM integrity_checks ic
        JOIN document_copies dc ON dc.id = ic.copy_id
        JOIN documents d ON d.id = dc.document_id
        WHERE dc.recipient_id = ?
        ORDER BY ic.id DESC
        LIMIT 15
        """,
        (recipient_id,),
    ).fetchall()

    return {
        "copies": copies,
        "integrity_checks": integrity_checks,
    }
