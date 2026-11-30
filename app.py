"""
ShadowLock Main Flask Application (RBAC Edition)
------------------------------------------------
Cryptography-Based Digital Fingerprinting and Data Leak Investigation System
with Role-Based Access Control (Admin and Recipient roles).

- Admins manage document uploads, fingerprint generation, distributed copies,
  leak investigations, full integrity verification, user accounts, and audit logs.
- Recipients log into a restricted portal to view/download only their own
  assigned copies and verify the SHA-256 integrity of their copies.
"""

import io
import os
import re
import secrets
from functools import wraps
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config
from database import (
    authenticate_user,
    create_user,
    db_session,
    get_dashboard_stats,
    get_or_create_recipient,
    get_recipient_portal_data,
    init_db,
    log_audit,
    utc_now_str,
)
from fingerprint import generate_unique_fingerprint
from integrity_check import calculate_sha256, verify_file_integrity
from investigation import investigate_leaked_pdf
from pdf_processor import embed_fingerprint_in_pdf, validate_pdf_file

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def create_app(test_config=None):
    """Application factory for ShadowLock RBAC."""
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    if os.environ.get("RENDER") or os.environ.get("SHADOWLOCK_TRUST_PROXY"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    Config.ensure_directories()
    for folder_key in (
        "UPLOAD_FOLDER",
        "GENERATED_COPIES_FOLDER",
        "INVESTIGATION_UPLOADS_FOLDER",
    ):
        os.makedirs(app.config[folder_key], exist_ok=True)
    os.makedirs(os.path.dirname(app.config["DATABASE_PATH"]), exist_ok=True)

    init_db(app.config["DATABASE_PATH"])

    def get_db():
        return db_session(app.config["DATABASE_PATH"])

    def allowed_pdf_filename(filename):
        return (
            bool(filename)
            and "." in filename
            and filename.rsplit(".", 1)[1].lower() in app.config["ALLOWED_EXTENSIONS"]
        )

    def make_safe_storage_name(original_filename, prefix="file"):
        cleaned = secure_filename(original_filename) or "document.pdf"
        if not cleaned.lower().endswith(".pdf"):
            cleaned = f"{cleaned}.pdf"
        token = secrets.token_hex(6)
        return f"{prefix}_{token}_{cleaned}"

    def safe_join_directory(directory, filename):
        """Ensure resolved path stays strictly inside `directory` (prevent path traversal)."""
        base = os.path.realpath(directory)
        target = os.path.realpath(os.path.join(base, filename))
        if not target.startswith(base + os.sep):
            abort(403)
        return target

    def format_bytes(num_bytes):
        for unit in ("B", "KB", "MB", "GB"):
            if num_bytes < 1024.0:
                return f"{num_bytes:.1f} {unit}" if unit != "B" else f"{int(num_bytes)} B"
            num_bytes /= 1024.0
        return f"{num_bytes:.1f} TB"

    app.jinja_env.filters["format_bytes"] = format_bytes

    @app.before_request
    def load_logged_in_user():
        """Load the authenticated user from SQLite into `g.current_user`."""
        user_id = session.get("user_id")
        g.current_user = None
        if user_id is not None:
            with get_db() as conn:
                user = conn.execute(
                    "SELECT id, name, email, role, recipient_id, is_active, created_at FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if user and user["is_active"]:
                    g.current_user = dict(user)
                else:
                    session.clear()

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.current_user is None:
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Authentication required"}), 401
                flash("Please sign in to access ShadowLock.", "warning")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)

        return wrapped

    def role_required(*allowed_roles):
        def decorator(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                if g.current_user is None:
                    if request.path.startswith("/api/"):
                        return jsonify({"error": "Authentication required"}), 401
                    flash("Please sign in to continue.", "warning")
                    return redirect(url_for("login", next=request.path))
                if g.current_user["role"] not in allowed_roles:
                    with get_db() as conn:
                        log_audit(
                            conn,
                            "Unauthorized Access Blocked",
                            (
                                f"User '{g.current_user['email']}' (role={g.current_user['role']}) "
                                f"attempted to access '{request.path}'."
                            ),
                        )
                    if request.path.startswith("/api/"):
                        return jsonify({"error": "Forbidden: insufficient role permissions"}), 403
                    return (
                        render_template(
                            "403.html",
                            active_page="",
                            required_roles=", ".join(allowed_roles),
                        ),
                        403,
                    )
                return view(*args, **kwargs)

            return wrapped

        return decorator

    @app.context_processor
    def inject_globals():
        return {
            "app_name": app.config["APP_NAME"],
            "app_subtitle": app.config["APP_SUBTITLE"],
            "app_version": app.config["APP_VERSION"],
            "max_upload_mb": int(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024)),
            "current_user": g.get("current_user"),
        }

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_err):
        max_mb = int(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024))
        flash(f"File exceeds the maximum allowed upload size of {max_mb} MB.", "danger")
        return redirect(request.referrer or url_for("login"))

    @app.errorhandler(403)
    def handle_forbidden(_err):
        return render_template("403.html", active_page="", required_roles="authorized role"), 403

    # ------------------------------------------------------------------
    # AUTHENTICATION ROUTES (ADMIN & RECIPIENT)
    # ------------------------------------------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.current_user is not None:
            if g.current_user["role"] == "admin":
                return redirect(url_for("dashboard"))
            return redirect(url_for("recipient_portal"))

        if request.method == "POST":
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            next_url = (request.form.get("next") or "").strip()

            with get_db() as conn:
                user, err_msg = authenticate_user(conn, email, password)
                if not user:
                    log_audit(
                        conn,
                        "Failed Login Attempt",
                        f"Failed sign-in attempt for email '{email}'.",
                    )
                    flash(err_msg, "danger")
                    return render_template(
                        "login.html",
                        default_admin_email=app.config["DEFAULT_ADMIN_EMAIL"],
                        next_url=next_url,
                    )

                session.clear()
                session["user_id"] = user["id"]
                session["user_role"] = user["role"]
                log_audit(
                    conn,
                    "User Logged In",
                    f"{user['role'].capitalize()} user '{user['email']}' signed in.",
                )

            flash(f"Welcome back, {user['name']}.", "success")

            # Prevent open redirect: allow only internal single-slash paths
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)

            if user["role"] == "admin":
                return redirect(url_for("dashboard"))
            return redirect(url_for("recipient_portal"))

        return render_template(
            "login.html",
            default_admin_email=app.config["DEFAULT_ADMIN_EMAIL"],
            next_url=request.args.get("next", ""),
        )

    @app.route("/register", methods=["GET", "POST"])
    def register():
        """Recipient self-registration (strictly creates 'recipient' accounts only)."""
        if g.current_user is not None:
            if g.current_user["role"] == "admin":
                return redirect(url_for("dashboard"))
            return redirect(url_for("recipient_portal"))

        if request.method == "POST":
            name = (request.form.get("name") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            if not name or not email or not password:
                flash("Full name, email, and password are required.", "danger")
                return render_template("register.html")

            if not EMAIL_REGEX.match(email):
                flash("Please enter a valid email address.", "danger")
                return render_template("register.html")

            if len(password) < 6:
                flash("Password must be at least 6 characters long.", "danger")
                return render_template("register.html")

            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("register.html")

            try:
                with get_db() as conn:
                    create_user(conn, name, email, password, role="recipient")
            except ValueError as exc:
                flash(str(exc), "danger")
                return render_template("register.html")

            flash(
                "Recipient portal account created successfully. Please sign in with your credentials.",
                "success",
            )
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/logout", methods=["POST", "GET"])
    def logout():
        if g.current_user is not None:
            with get_db() as conn:
                log_audit(
                    conn,
                    "User Logged Out",
                    f"{g.current_user['role'].capitalize()} user '{g.current_user['email']}' signed out.",
                )
        session.clear()
        flash("You have been signed out.", "info")
        return redirect(url_for("login"))

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        """Shared account profile & password change page for Admin and Recipient users."""
        if request.method == "POST":
            current_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""

            if not current_pw or not new_pw:
                flash("Current password and new password are required.", "danger")
                return redirect(url_for("profile"))

            if len(new_pw) < 6:
                flash("New password must be at least 6 characters long.", "danger")
                return redirect(url_for("profile"))

            if new_pw != confirm_pw:
                flash("New password and confirmation do not match.", "danger")
                return redirect(url_for("profile"))

            with get_db() as conn:
                user_row = conn.execute(
                    "SELECT id, password_hash, email FROM users WHERE id = ?",
                    (g.current_user["id"],),
                ).fetchone()
                if not user_row or not check_password_hash(user_row["password_hash"], current_pw):
                    flash("Current password is incorrect.", "danger")
                    return redirect(url_for("profile"))

                conn.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(new_pw), user_row["id"]),
                )
                log_audit(
                    conn,
                    "Password Updated",
                    f"User '{user_row['email']}' updated their account password.",
                )

            flash("Password updated successfully.", "success")
            return redirect(url_for("profile"))

        return render_template("profile.html", active_page="profile")

    # ------------------------------------------------------------------
    # RECIPIENT PORTAL ROUTES (ROLE: RECIPIENT)
    # ------------------------------------------------------------------
    @app.route("/portal")
    @role_required("recipient")
    def recipient_portal():
        query = (request.args.get("q") or "").strip()
        with get_db() as conn:
            portal_data = get_recipient_portal_data(
                conn, g.current_user["recipient_id"], query=query
            )

        return render_template(
            "recipient_portal.html",
            active_page="portal",
            copies=portal_data["copies"],
            integrity_checks=portal_data["integrity_checks"],
            query=query,
        )

    @app.route("/portal/copies/<int:copy_id>/download")
    @role_required("recipient")
    def recipient_download_copy(copy_id):
        with get_db() as conn:
            copy_row = conn.execute(
                """
                SELECT dc.*, d.doc_code, r.email AS recipient_email
                FROM document_copies dc
                JOIN documents d ON d.id = dc.document_id
                JOIN recipients r ON r.id = dc.recipient_id
                WHERE dc.id = ?
                """,
                (copy_id,),
            ).fetchone()

            if not copy_row:
                abort(404)

            # Enforce strict per-recipient ownership
            if copy_row["recipient_id"] != g.current_user["recipient_id"]:
                log_audit(
                    conn,
                    "Unauthorized Access Blocked",
                    (
                        f"Recipient '{g.current_user['email']}' attempted to download "
                        f"copy {copy_row['copy_code']} belonging to another recipient."
                    ),
                    document_id=copy_row["document_id"],
                    copy_id=copy_id,
                )
                abort(403)

            safe_join_directory(
                app.config["GENERATED_COPIES_FOLDER"], copy_row["copy_filename"]
            )
            log_audit(
                conn,
                "PDF Downloaded",
                (
                    f"Recipient '{g.current_user['email']}' downloaded assigned copy "
                    f"{copy_row['copy_code']} ({copy_row['fingerprint_id']})."
                ),
                document_id=copy_row["document_id"],
                copy_id=copy_id,
            )

        return send_from_directory(
            app.config["GENERATED_COPIES_FOLDER"],
            copy_row["copy_filename"],
            as_attachment=True,
            download_name=copy_row["copy_filename"],
        )

    @app.route("/portal/integrity", methods=["GET", "POST"])
    @role_required("recipient")
    def recipient_integrity():
        verification_result = None
        preselect_copy_id = request.args.get("copy_id", type=int)

        with get_db() as conn:
            portal_data = get_recipient_portal_data(conn, g.current_user["recipient_id"])

        if request.method == "POST":
            target_copy_id = request.form.get("copy_id", type=int)
            verify_file = request.files.get("verify_file")

            if not target_copy_id:
                flash("Please select one of your assigned document copies.", "danger")
                return redirect(url_for("recipient_integrity"))

            if not verify_file or not verify_file.filename:
                flash("Please upload a PDF file to verify.", "danger")
                return redirect(url_for("recipient_integrity"))

            if not allowed_pdf_filename(verify_file.filename):
                flash("Invalid file type. Only PDF (.pdf) files are accepted.", "danger")
                return redirect(url_for("recipient_integrity"))

            safe_name = secure_filename(verify_file.filename) or "verify.pdf"
            temp_name = make_safe_storage_name(safe_name, prefix="rchk")
            temp_path = safe_join_directory(
                app.config["INVESTIGATION_UPLOADS_FOLDER"], temp_name
            )
            verify_file.save(temp_path)

            try:
                with get_db() as conn:
                    row = conn.execute(
                        "SELECT * FROM document_copies WHERE id = ?",
                        (target_copy_id,),
                    ).fetchone()
                    if not row:
                        flash("Selected copy record was not found.", "danger")
                        return redirect(url_for("recipient_integrity"))

                    if row["recipient_id"] != g.current_user["recipient_id"]:
                        log_audit(
                            conn,
                            "Unauthorized Access Blocked",
                            (
                                f"Recipient '{g.current_user['email']}' attempted to verify "
                                f"copy ID {target_copy_id} belonging to another recipient."
                            ),
                            document_id=row["document_id"],
                            copy_id=row["id"],
                        )
                        abort(403)

                    verification_result = verify_file_integrity(
                        conn,
                        temp_path,
                        safe_name,
                        row["copy_hash"],
                        document_id=row["document_id"],
                        copy_id=row["id"],
                    )
                    verification_result["target_label"] = f"{row['copy_code']} ({row['fingerprint_id']})"
                    preselect_copy_id = row["id"]
            finally:
                if os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass

            with get_db() as conn:
                portal_data = get_recipient_portal_data(conn, g.current_user["recipient_id"])

            if verification_result["result"] == "MATCH":
                flash("SHA-256 Verification MATCH: Your copy matches the registered reference.", "success")
            else:
                flash("SHA-256 Verification MISMATCH: File content differs from the registered reference.", "danger")

        return render_template(
            "recipient_integrity.html",
            active_page="portal_integrity",
            copies=portal_data["copies"],
            history=portal_data["integrity_checks"],
            verification_result=verification_result,
            preselect_copy_id=preselect_copy_id,
        )

    # ------------------------------------------------------------------
    # MODULE 1: ADMIN DASHBOARD (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/")
    @login_required
    def dashboard():
        if g.current_user["role"] == "recipient":
            return redirect(url_for("recipient_portal"))

        with get_db() as conn:
            data = get_dashboard_stats(conn)

        doc_labels = [row["doc_code"] for row in data["doc_distribution"]]
        doc_counts = [row["copy_count"] for row in data["doc_distribution"]]
        doc_titles = [row["title"] for row in data["doc_distribution"]]

        inv_breakdown = [
            data["stats"]["successful_matches"],
            data["stats"]["uncertain_investigations"],
            data["stats"]["no_match_investigations"],
        ]

        return render_template(
            "dashboard.html",
            active_page="dashboard",
            stats=data["stats"],
            recent_documents=data["recent_documents"],
            recent_copies=data["recent_copies"],
            recent_investigations=data["recent_investigations"],
            recent_integrity_checks=data["recent_integrity_checks"],
            chart_doc_labels=doc_labels,
            chart_doc_counts=doc_counts,
            chart_doc_titles=doc_titles,
            chart_inv_breakdown=inv_breakdown,
        )

    # ------------------------------------------------------------------
    # MODULE 2: DOCUMENT UPLOAD (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/upload", methods=["GET", "POST"])
    @role_required("admin")
    def upload_document():
        uploaded_doc = None

        if request.method == "POST":
            title = (request.form.get("title") or "").strip()
            description = (request.form.get("description") or "").strip()
            pdf_file = request.files.get("document_file")

            if not title:
                flash("Document title is required.", "danger")
                return render_template("upload.html", active_page="upload")

            if len(title) > 150:
                flash("Document title must be 150 characters or fewer.", "danger")
                return render_template("upload.html", active_page="upload")

            if not pdf_file or not pdf_file.filename:
                flash("Please select a PDF file to upload.", "danger")
                return render_template("upload.html", active_page="upload")

            if not allowed_pdf_filename(pdf_file.filename):
                flash("Invalid file type. Only PDF (.pdf) documents are allowed.", "danger")
                return render_template("upload.html", active_page="upload")

            original_filename = secure_filename(pdf_file.filename) or "document.pdf"
            stored_filename = make_safe_storage_name(original_filename, prefix="orig")
            dest_path = safe_join_directory(app.config["UPLOAD_FOLDER"], stored_filename)
            pdf_file.save(dest_path)

            is_valid, err_msg, page_count = validate_pdf_file(dest_path)
            if not is_valid:
                if os.path.exists(dest_path):
                    os.remove(dest_path)
                flash(err_msg, "danger")
                return render_template("upload.html", active_page="upload")

            file_size = os.path.getsize(dest_path)
            original_hash = calculate_sha256(dest_path)
            uploaded_at = utc_now_str()

            with get_db() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO documents (
                        title, description, original_filename, stored_filename,
                        file_size, original_hash, uploaded_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        title,
                        description,
                        original_filename,
                        stored_filename,
                        file_size,
                        original_hash,
                        uploaded_at,
                    ),
                )
                doc_id = cursor.lastrowid
                doc_code = f"{Config.DOCUMENT_CODE_PREFIX}-{doc_id:03d}"
                conn.execute(
                    "UPDATE documents SET doc_code = ? WHERE id = ?",
                    (doc_code, doc_id),
                )

                log_audit(
                    conn,
                    "Document Uploaded",
                    (
                        f"Uploaded '{title}' ({doc_code}, file '{original_filename}', "
                        f"{page_count} page(s), SHA-256: {original_hash[:16]}...)."
                    ),
                    document_id=doc_id,
                )

                uploaded_doc = dict(
                    conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
                )
                uploaded_doc["page_count"] = page_count

            flash(
                f"Document '{title}' registered successfully as {doc_code}. Original PDF preserved unmodified.",
                "success",
            )

        return render_template(
            "upload.html",
            active_page="upload",
            uploaded_doc=uploaded_doc,
        )

    # ------------------------------------------------------------------
    # MODULE 3 & 4: FINGERPRINT GENERATION & PDF EMBEDDING (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/fingerprint", methods=["GET", "POST"])
    @role_required("admin")
    def generate_fingerprints():
        selected_doc_id = request.args.get("document_id", type=int)
        generated_batch = []
        selected_document = None

        with get_db() as conn:
            documents = conn.execute(
                "SELECT id, doc_code, title, original_filename, uploaded_at FROM documents ORDER BY id DESC"
            ).fetchall()

        if request.method == "POST":
            doc_id = request.form.get("document_id", type=int)
            names = request.form.getlist("recipient_name[]")
            emails = request.form.getlist("recipient_email[]")
            selected_doc_id = doc_id

            if not doc_id:
                flash("Please select a registered document.", "danger")
                return render_template(
                    "fingerprint.html",
                    active_page="fingerprint",
                    documents=documents,
                    selected_doc_id=selected_doc_id,
                    generated_batch=generated_batch,
                )

            recipients_input = []
            seen_emails = set()
            for raw_name, raw_email in zip(names, emails):
                clean_name = (raw_name or "").strip()
                clean_email = (raw_email or "").strip().lower()
                if not clean_name and not clean_email:
                    continue
                if not clean_name or not clean_email:
                    flash("Each recipient row must include both a name and an email address.", "danger")
                    return render_template(
                        "fingerprint.html",
                        active_page="fingerprint",
                        documents=documents,
                        selected_doc_id=selected_doc_id,
                        generated_batch=generated_batch,
                    )
                if not EMAIL_REGEX.match(clean_email):
                    flash(f"Invalid email address format: '{clean_email}'.", "danger")
                    return render_template(
                        "fingerprint.html",
                        active_page="fingerprint",
                        documents=documents,
                        selected_doc_id=selected_doc_id,
                        generated_batch=generated_batch,
                    )
                if clean_email in seen_emails:
                    flash(
                        f"Duplicate recipient email '{clean_email}' in the same generation batch.",
                        "warning",
                    )
                    return render_template(
                        "fingerprint.html",
                        active_page="fingerprint",
                        documents=documents,
                        selected_doc_id=selected_doc_id,
                        generated_batch=generated_batch,
                    )
                seen_emails.add(clean_email)
                recipients_input.append((clean_name, clean_email))

            if not recipients_input:
                flash("Please enter at least one recipient (name and email).", "danger")
                return render_template(
                    "fingerprint.html",
                    active_page="fingerprint",
                    documents=documents,
                    selected_doc_id=selected_doc_id,
                    generated_batch=generated_batch,
                )

            with get_db() as conn:
                doc_row = conn.execute(
                    "SELECT * FROM documents WHERE id = ?",
                    (doc_id,),
                ).fetchone()

                if not doc_row:
                    flash("Selected document was not found.", "danger")
                    return redirect(url_for("generate_fingerprints"))

                selected_document = dict(doc_row)
                source_path = safe_join_directory(
                    app.config["UPLOAD_FOLDER"], doc_row["stored_filename"]
                )
                if not os.path.isfile(source_path):
                    flash("Original PDF file is missing on disk. Cannot generate copies.", "danger")
                    return redirect(url_for("generate_fingerprints"))

                created_files = []
                try:
                    for rec_name, rec_email in recipients_input:
                        recipient_id, _ = get_or_create_recipient(conn, rec_name, rec_email)
                        # If a recipient portal account exists with this email, ensure it's linked
                        conn.execute(
                            "UPDATE users SET recipient_id = ? WHERE LOWER(email) = ? AND role = 'recipient' AND recipient_id IS NULL",
                            (recipient_id, rec_email),
                        )

                        fingerprint_id = generate_unique_fingerprint(conn)

                        base_stem = os.path.splitext(
                            secure_filename(doc_row["original_filename"]) or "document"
                        )[0]
                        copy_filename = (
                            f"{doc_row['doc_code']}_{fingerprint_id}_{base_stem}_{secrets.token_hex(3)}.pdf"
                        )
                        output_path = safe_join_directory(
                            app.config["GENERATED_COPIES_FOLDER"], copy_filename
                        )

                        embed_fingerprint_in_pdf(
                            source_path,
                            output_path,
                            doc_row["doc_code"],
                            fingerprint_id,
                        )
                        created_files.append(output_path)

                        copy_hash = calculate_sha256(output_path)
                        created_at = utc_now_str()

                        cursor = conn.execute(
                            """
                            INSERT INTO document_copies (
                                document_id, recipient_id, fingerprint_id,
                                copy_filename, copy_hash, created_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (
                                doc_id,
                                recipient_id,
                                fingerprint_id,
                                copy_filename,
                                copy_hash,
                                created_at,
                            ),
                        )
                        copy_id = cursor.lastrowid
                        copy_code = f"{Config.COPY_CODE_PREFIX}-{copy_id:04d}"
                        conn.execute(
                            "UPDATE document_copies SET copy_code = ? WHERE id = ?",
                            (copy_code, copy_id),
                        )

                        log_audit(
                            conn,
                            "Fingerprint Generated",
                            (
                                f"Generated unique fingerprint {fingerprint_id} for "
                                f"{rec_name} ({rec_email}) on {doc_row['doc_code']}."
                            ),
                            document_id=doc_id,
                            copy_id=copy_id,
                        )
                        log_audit(
                            conn,
                            "Personalized PDF Created",
                            (
                                f"Created personalized copy {copy_code} ({copy_filename}) "
                                f"with SHA-256 {copy_hash[:16]}..."
                            ),
                            document_id=doc_id,
                            copy_id=copy_id,
                        )

                        generated_batch.append(
                            {
                                "id": copy_id,
                                "copy_code": copy_code,
                                "recipient_name": rec_name,
                                "recipient_email": rec_email,
                                "fingerprint_id": fingerprint_id,
                                "copy_filename": copy_filename,
                                "copy_hash": copy_hash,
                                "created_at": created_at,
                            }
                        )
                except Exception as exc:
                    for fpath in created_files:
                        if os.path.exists(fpath):
                            try:
                                os.remove(fpath)
                            except OSError:
                                pass
                    raise exc

            flash(
                f"Generated {len(generated_batch)} unique fingerprinted PDF cop{'y' if len(generated_batch) == 1 else 'ies'} for {doc_row['doc_code']}.",
                "success",
            )

        return render_template(
            "fingerprint.html",
            active_page="fingerprint",
            documents=documents,
            selected_doc_id=selected_doc_id,
            selected_document=selected_document,
            generated_batch=generated_batch,
        )

    # ------------------------------------------------------------------
    # MODULE 7: REGISTERED DOCUMENTS (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/documents")
    @role_required("admin")
    def list_documents():
        query = (request.args.get("q") or "").strip()
        copy_filter = (request.args.get("filter") or "all").strip()

        sql = """
            SELECT d.*, COUNT(dc.id) AS copy_count
            FROM documents d
            LEFT JOIN document_copies dc ON dc.document_id = d.id
            WHERE 1=1
        """
        params = []

        if query:
            like_q = f"%{query}%"
            sql += " AND (d.doc_code LIKE ? OR d.title LIKE ? OR d.original_filename LIKE ? OR d.original_hash LIKE ?)"
            params.extend([like_q, like_q, like_q, like_q])

        sql += " GROUP BY d.id"

        if copy_filter == "distributed":
            sql += " HAVING COUNT(dc.id) > 0"
        elif copy_filter == "pending":
            sql += " HAVING COUNT(dc.id) = 0"

        sql += " ORDER BY d.id DESC"

        with get_db() as conn:
            documents = conn.execute(sql, params).fetchall()

        return render_template(
            "documents.html",
            active_page="documents",
            documents=documents,
            query=query,
            copy_filter=copy_filter,
        )

    @app.route("/documents/<int:doc_id>")
    @role_required("admin")
    def document_details(doc_id):
        with get_db() as conn:
            document = conn.execute(
                "SELECT * FROM documents WHERE id = ?", (doc_id,)
            ).fetchone()
            if not document:
                abort(404)

            copies = conn.execute(
                """
                SELECT dc.*, r.name AS recipient_name, r.email AS recipient_email
                FROM document_copies dc
                JOIN recipients r ON r.id = dc.recipient_id
                WHERE dc.document_id = ?
                ORDER BY dc.id DESC
                """,
                (doc_id,),
            ).fetchall()

            integrity_logs = conn.execute(
                """
                SELECT * FROM integrity_checks
                WHERE document_id = ?
                ORDER BY id DESC
                LIMIT 10
                """,
                (doc_id,),
            ).fetchall()

        return render_template(
            "document_details.html",
            active_page="documents",
            document=document,
            copies=copies,
            integrity_logs=integrity_logs,
        )

    @app.route("/documents/<int:doc_id>/download")
    @role_required("admin")
    def download_original_document(doc_id):
        with get_db() as conn:
            doc_row = conn.execute(
                "SELECT * FROM documents WHERE id = ?", (doc_id,)
            ).fetchone()
            if not doc_row:
                abort(404)

            safe_join_directory(app.config["UPLOAD_FOLDER"], doc_row["stored_filename"])
            log_audit(
                conn,
                "PDF Downloaded",
                f"Admin downloaded original registered PDF '{doc_row['original_filename']}' ({doc_row['doc_code']}).",
                document_id=doc_id,
            )

        return send_from_directory(
            app.config["UPLOAD_FOLDER"],
            doc_row["stored_filename"],
            as_attachment=True,
            download_name=doc_row["original_filename"],
        )

    # ------------------------------------------------------------------
    # MODULE 8: DISTRIBUTED COPIES (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/copies")
    @role_required("admin")
    def list_copies():
        query = (request.args.get("q") or "").strip()
        document_id = request.args.get("document_id", type=int)

        sql = """
            SELECT dc.*, d.title AS document_title, d.doc_code,
                   r.name AS recipient_name, r.email AS recipient_email
            FROM document_copies dc
            JOIN documents d ON d.id = dc.document_id
            JOIN recipients r ON r.id = dc.recipient_id
            WHERE 1=1
        """
        params = []

        if document_id:
            sql += " AND dc.document_id = ?"
            params.append(document_id)

        if query:
            like_q = f"%{query}%"
            sql += """
                AND (
                    dc.copy_code LIKE ?
                    OR dc.fingerprint_id LIKE ?
                    OR dc.copy_filename LIKE ?
                    OR d.title LIKE ?
                    OR d.doc_code LIKE ?
                    OR r.name LIKE ?
                    OR r.email LIKE ?
                )
            """
            params.extend([like_q] * 7)

        sql += " ORDER BY dc.id DESC"

        with get_db() as conn:
            copies = conn.execute(sql, params).fetchall()
            documents = conn.execute(
                "SELECT id, doc_code, title FROM documents ORDER BY id DESC"
            ).fetchall()

        return render_template(
            "copies.html",
            active_page="copies",
            copies=copies,
            documents=documents,
            query=query,
            selected_document_id=document_id,
        )

    @app.route("/copies/<int:copy_id>/download")
    @role_required("admin")
    def download_copy(copy_id):
        with get_db() as conn:
            copy_row = conn.execute(
                """
                SELECT dc.*, d.doc_code, r.email AS recipient_email
                FROM document_copies dc
                JOIN documents d ON d.id = dc.document_id
                JOIN recipients r ON r.id = dc.recipient_id
                WHERE dc.id = ?
                """,
                (copy_id,),
            ).fetchone()
            if not copy_row:
                abort(404)

            safe_join_directory(
                app.config["GENERATED_COPIES_FOLDER"], copy_row["copy_filename"]
            )
            log_audit(
                conn,
                "PDF Downloaded",
                (
                    f"Admin downloaded personalized copy {copy_row['copy_code']} "
                    f"({copy_row['fingerprint_id']}, {copy_row['recipient_email']})."
                ),
                document_id=copy_row["document_id"],
                copy_id=copy_id,
            )

        return send_from_directory(
            app.config["GENERATED_COPIES_FOLDER"],
            copy_row["copy_filename"],
            as_attachment=True,
            download_name=copy_row["copy_filename"],
        )

    @app.route("/api/copies/<int:copy_id>")
    @role_required("admin")
    def api_copy_details(copy_id):
        """Return safe metadata for a distributed copy (admin only)."""
        with get_db() as conn:
            row = conn.execute(
                """
                SELECT dc.id, dc.copy_code, dc.fingerprint_id, dc.copy_filename,
                       dc.copy_hash, dc.created_at,
                       d.id AS document_id, d.doc_code, d.title AS document_title,
                       d.original_filename, d.original_hash,
                       r.name AS recipient_name, r.email AS recipient_email
                FROM document_copies dc
                JOIN documents d ON d.id = dc.document_id
                JOIN recipients r ON r.id = dc.recipient_id
                WHERE dc.id = ?
                """,
                (copy_id,),
            ).fetchone()
            if not row:
                return jsonify({"error": "Copy not found"}), 404

            last_check = conn.execute(
                """
                SELECT result, calculated_hash, checked_at
                FROM integrity_checks
                WHERE copy_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (copy_id,),
            ).fetchone()

        payload = dict(row)
        payload["latest_integrity_check"] = dict(last_check) if last_check else None
        return jsonify(payload)

    # ------------------------------------------------------------------
    # MODULE 6: LEAK INVESTIGATION (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/investigate", methods=["GET", "POST"])
    @role_required("admin")
    def investigate():
        investigation_result = None

        if request.method == "POST":
            suspected_file = request.files.get("suspected_file")

            if not suspected_file or not suspected_file.filename:
                flash("Please upload a suspected leaked PDF file to investigate.", "danger")
                return redirect(url_for("investigate"))

            if not allowed_pdf_filename(suspected_file.filename):
                flash("Only PDF (.pdf) files can be analyzed by the investigation engine.", "danger")
                return redirect(url_for("investigate"))

            original_name = secure_filename(suspected_file.filename) or "suspected_leak.pdf"
            stored_name = make_safe_storage_name(original_name, prefix="inv")
            dest_path = safe_join_directory(
                app.config["INVESTIGATION_UPLOADS_FOLDER"], stored_name
            )
            suspected_file.save(dest_path)

            with get_db() as conn:
                investigation_result = investigate_leaked_pdf(conn, dest_path, original_name)

            if investigation_result["result"] == "MATCH FOUND":
                flash(
                    f"Investigation {investigation_result['investigation_code']}: Fingerprint match found.",
                    "success",
                )
            elif investigation_result["result"] == "UNCERTAIN":
                flash(
                    f"Investigation {investigation_result['investigation_code']}: Result is UNCERTAIN.",
                    "warning",
                )
            else:
                flash(
                    f"Investigation {investigation_result['investigation_code']}: No reliable match found.",
                    "info",
                )

        with get_db() as conn:
            recent_history = conn.execute(
                """
                SELECT i.*, dc.copy_code, r.name AS recipient_name, d.title AS document_title
                FROM investigations i
                LEFT JOIN document_copies dc ON dc.id = i.matched_copy_id
                LEFT JOIN recipients r ON r.id = dc.recipient_id
                LEFT JOIN documents d ON d.id = dc.document_id
                ORDER BY i.id DESC
                LIMIT 5
                """
            ).fetchall()

        return render_template(
            "investigation.html",
            active_page="investigate",
            investigation_result=investigation_result,
            recent_history=recent_history,
        )

    @app.route("/investigations")
    @role_required("admin")
    def investigation_history():
        query = (request.args.get("q") or "").strip()
        result_filter = (request.args.get("result") or "all").strip()

        sql = """
            SELECT i.*, dc.copy_code, dc.fingerprint_id AS matched_fingerprint,
                   r.name AS recipient_name, r.email AS recipient_email,
                   d.doc_code, d.title AS document_title
            FROM investigations i
            LEFT JOIN document_copies dc ON dc.id = i.matched_copy_id
            LEFT JOIN recipients r ON r.id = dc.recipient_id
            LEFT JOIN documents d ON d.id = dc.document_id
            WHERE 1=1
        """
        params = []

        if result_filter != "all":
            sql += " AND i.result = ?"
            params.append(result_filter)

        if query:
            like_q = f"%{query}%"
            sql += """
                AND (
                    i.investigation_code LIKE ?
                    OR i.uploaded_filename LIKE ?
                    OR i.extracted_fingerprint LIKE ?
                    OR r.name LIKE ?
                    OR r.email LIKE ?
                    OR d.title LIKE ?
                )
            """
            params.extend([like_q] * 6)

        sql += " ORDER BY i.id DESC"

        with get_db() as conn:
            investigations = conn.execute(sql, params).fetchall()

        return render_template(
            "investigation_history.html",
            active_page="investigate",
            investigations=investigations,
            query=query,
            result_filter=result_filter,
        )

    # ------------------------------------------------------------------
    # MODULE 5: SHA-256 INTEGRITY VERIFICATION (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/integrity", methods=["GET", "POST"])
    @role_required("admin")
    def integrity_verification():
        verification_result = None
        preselect_doc_id = request.args.get("document_id", type=int)
        preselect_copy_id = request.args.get("copy_id", type=int)

        with get_db() as conn:
            documents = conn.execute(
                "SELECT id, doc_code, title, original_filename, original_hash FROM documents ORDER BY id DESC"
            ).fetchall()
            copies = conn.execute(
                """
                SELECT dc.id, dc.copy_code, dc.fingerprint_id, dc.copy_filename, dc.copy_hash,
                       d.doc_code, d.title AS document_title, r.name AS recipient_name
                FROM document_copies dc
                JOIN documents d ON d.id = dc.document_id
                JOIN recipients r ON r.id = dc.recipient_id
                ORDER BY dc.id DESC
                """
            ).fetchall()

        if request.method == "POST":
            target_type = (request.form.get("target_type") or "document").strip()
            target_doc_id = request.form.get("document_id", type=int)
            target_copy_id = request.form.get("copy_id", type=int)
            verify_file = request.files.get("verify_file")

            if not verify_file or not verify_file.filename:
                flash("Please select a PDF file to verify.", "danger")
                return redirect(url_for("integrity_verification"))

            if not allowed_pdf_filename(verify_file.filename):
                flash("Invalid file type. Only PDF (.pdf) files are accepted.", "danger")
                return redirect(url_for("integrity_verification"))

            safe_name = secure_filename(verify_file.filename) or "verify.pdf"
            temp_name = make_safe_storage_name(safe_name, prefix="chk")
            temp_path = safe_join_directory(
                app.config["INVESTIGATION_UPLOADS_FOLDER"], temp_name
            )
            verify_file.save(temp_path)

            try:
                with get_db() as conn:
                    if target_type == "copy":
                        if not target_copy_id:
                            flash("Please select a registered distributed copy.", "danger")
                            return redirect(url_for("integrity_verification"))
                        row = conn.execute(
                            "SELECT * FROM document_copies WHERE id = ?",
                            (target_copy_id,),
                        ).fetchone()
                        if not row:
                            flash("Selected distributed copy was not found.", "danger")
                            return redirect(url_for("integrity_verification"))
                        verification_result = verify_file_integrity(
                            conn,
                            temp_path,
                            safe_name,
                            row["copy_hash"],
                            document_id=row["document_id"],
                            copy_id=row["id"],
                        )
                        verification_result["target_label"] = f"{row['copy_code']} ({row['fingerprint_id']})"
                        preselect_copy_id = row["id"]
                    else:
                        if not target_doc_id:
                            flash("Please select a registered original document.", "danger")
                            return redirect(url_for("integrity_verification"))
                        row = conn.execute(
                            "SELECT * FROM documents WHERE id = ?",
                            (target_doc_id,),
                        ).fetchone()
                        if not row:
                            flash("Selected document was not found.", "danger")
                            return redirect(url_for("integrity_verification"))
                        verification_result = verify_file_integrity(
                            conn,
                            temp_path,
                            safe_name,
                            row["original_hash"],
                            document_id=row["id"],
                            copy_id=None,
                        )
                        verification_result["target_label"] = f"{row['doc_code']} - {row['title']}"
                        preselect_doc_id = row["id"]
            finally:
                if os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass

            if verification_result["result"] == "MATCH":
                flash("SHA-256 Verification MATCH: File is byte-for-byte identical to the stored reference.", "success")
            else:
                flash("SHA-256 Verification MISMATCH: File content differs from the stored reference hash.", "danger")

        with get_db() as conn:
            history = conn.execute(
                """
                SELECT ic.*, d.doc_code, d.title AS document_title, dc.copy_code
                FROM integrity_checks ic
                LEFT JOIN documents d ON d.id = ic.document_id
                LEFT JOIN document_copies dc ON dc.id = ic.copy_id
                ORDER BY ic.id DESC
                LIMIT 20
                """
            ).fetchall()

        return render_template(
            "integrity.html",
            active_page="integrity",
            documents=documents,
            copies=copies,
            verification_result=verification_result,
            history=history,
            preselect_doc_id=preselect_doc_id,
            preselect_copy_id=preselect_copy_id,
        )

    @app.route("/integrity/tamper-sample/<target_type>/<int:target_id>")
    @role_required("admin")
    def download_tampered_sample(target_type, target_id):
        """Download an in-memory modified copy of a registered PDF to test MISMATCH."""
        with get_db() as conn:
            if target_type == "copy":
                row = conn.execute(
                    "SELECT copy_filename FROM document_copies WHERE id = ?",
                    (target_id,),
                ).fetchone()
                if not row:
                    abort(404)
                source_path = safe_join_directory(
                    app.config["GENERATED_COPIES_FOLDER"], row["copy_filename"]
                )
                out_name = f"MODIFIED_TEST_{row['copy_filename']}"
            elif target_type == "document":
                row = conn.execute(
                    "SELECT stored_filename, original_filename FROM documents WHERE id = ?",
                    (target_id,),
                ).fetchone()
                if not row:
                    abort(404)
                source_path = safe_join_directory(
                    app.config["UPLOAD_FOLDER"], row["stored_filename"]
                )
                out_name = f"MODIFIED_TEST_{row['original_filename']}"
            else:
                abort(400)

        if not os.path.isfile(source_path):
            abort(404)

        with open(source_path, "rb") as f:
            raw_bytes = f.read()

        modified_stream = io.BytesIO(raw_bytes + b"\n% ShadowLock Integrity Test Modification\n")
        modified_stream.seek(0)
        return send_file(
            modified_stream,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=out_name,
        )

    # ------------------------------------------------------------------
    # MODULE 9: AUDIT LOGS (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/audit-logs")
    @role_required("admin")
    def audit_logs():
        query = (request.args.get("q") or "").strip()
        action_filter = (request.args.get("action") or "all").strip()

        sql = """
            SELECT al.*, d.doc_code, dc.copy_code
            FROM audit_logs al
            LEFT JOIN documents d ON d.id = al.document_id
            LEFT JOIN document_copies dc ON dc.id = al.copy_id
            WHERE 1=1
        """
        params = []

        if action_filter != "all":
            sql += " AND al.action = ?"
            params.append(action_filter)

        if query:
            like_q = f"%{query}%"
            sql += """
                AND (
                    al.action LIKE ?
                    OR al.details LIKE ?
                    OR d.doc_code LIKE ?
                    OR dc.copy_code LIKE ?
                )
            """
            params.extend([like_q] * 4)

        sql += " ORDER BY al.id DESC LIMIT 500"

        with get_db() as conn:
            logs = conn.execute(sql, params).fetchall()
            actions = [
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT action FROM audit_logs ORDER BY action ASC"
                ).fetchall()
            ]

        return render_template(
            "audit_logs.html",
            active_page="audit_logs",
            logs=logs,
            actions=actions,
            query=query,
            action_filter=action_filter,
        )

    # ------------------------------------------------------------------
    # USER & ROLE MANAGEMENT (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/users", methods=["GET", "POST"])
    @role_required("admin")
    def manage_users():
        if request.method == "POST":
            name = (request.form.get("name") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            role = (request.form.get("role") or "recipient").strip()

            if not name or not email or not password:
                flash("Name, email, and password are required to create a user.", "danger")
                return redirect(url_for("manage_users"))

            if not EMAIL_REGEX.match(email):
                flash(f"Invalid email format: '{email}'.", "danger")
                return redirect(url_for("manage_users"))

            if len(password) < 6:
                flash("Password must be at least 6 characters.", "danger")
                return redirect(url_for("manage_users"))

            try:
                with get_db() as conn:
                    create_user(conn, name, email, password, role=role)
                flash(f"Created {role} account for {name} ({email}).", "success")
            except ValueError as exc:
                flash(str(exc), "danger")
            return redirect(url_for("manage_users"))

        with get_db() as conn:
            users = conn.execute(
                """
                SELECT u.id, u.name, u.email, u.role, u.recipient_id, u.is_active, u.created_at,
                       COUNT(dc.id) AS copy_count
                FROM users u
                LEFT JOIN document_copies dc ON dc.recipient_id = u.recipient_id
                GROUP BY u.id
                ORDER BY u.role ASC, u.id DESC
                """
            ).fetchall()

            unlinked_recipients = conn.execute(
                """
                SELECT r.id, r.name, r.email, COUNT(dc.id) AS copy_count
                FROM recipients r
                LEFT JOIN users u ON LOWER(u.email) = LOWER(r.email)
                LEFT JOIN document_copies dc ON dc.recipient_id = r.id
                WHERE u.id IS NULL
                GROUP BY r.id
                ORDER BY r.id DESC
                """
            ).fetchall()

        return render_template(
            "users.html",
            active_page="users",
            users=users,
            unlinked_recipients=unlinked_recipients,
        )

    @app.route("/users/<int:user_id>/toggle", methods=["POST"])
    @role_required("admin")
    def toggle_user_status(user_id):
        if user_id == g.current_user["id"]:
            flash("You cannot deactivate your own active administrator session.", "warning")
            return redirect(url_for("manage_users"))

        with get_db() as conn:
            row = conn.execute(
                "SELECT id, email, is_active FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if not row:
                abort(404)
            new_status = 0 if row["is_active"] else 1
            conn.execute(
                "UPDATE users SET is_active = ? WHERE id = ?",
                (new_status, user_id),
            )
            log_audit(
                conn,
                "User Status Updated",
                f"Admin set account '{row['email']}' active={bool(new_status)}.",
            )

        flash(f"Updated status for {row['email']}.", "success")
        return redirect(url_for("manage_users"))

    # ------------------------------------------------------------------
    # MODULE 10: SETTINGS (ROLE: ADMIN)
    # ------------------------------------------------------------------
    @app.route("/settings")
    @role_required("admin")
    def settings():
        def folder_stats(folder_path):
            if not os.path.isdir(folder_path):
                return {"file_count": 0, "total_bytes": 0}
            files = [
                os.path.join(folder_path, name)
                for name in os.listdir(folder_path)
                if os.path.isfile(os.path.join(folder_path, name))
            ]
            return {
                "file_count": len(files),
                "total_bytes": sum(os.path.getsize(p) for p in files),
            }

        with get_db() as conn:
            table_counts = {
                "users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                "documents": conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0],
                "recipients": conn.execute("SELECT COUNT(*) FROM recipients").fetchone()[0],
                "document_copies": conn.execute("SELECT COUNT(*) FROM document_copies").fetchone()[0],
                "investigations": conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0],
                "integrity_checks": conn.execute("SELECT COUNT(*) FROM integrity_checks").fetchone()[0],
                "audit_logs": conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0],
            }

        db_size = (
            os.path.getsize(app.config["DATABASE_PATH"])
            if os.path.isfile(app.config["DATABASE_PATH"])
            else 0
        )

        storage_info = {
            "uploads": folder_stats(app.config["UPLOAD_FOLDER"]),
            "generated_copies": folder_stats(app.config["GENERATED_COPIES_FOLDER"]),
            "investigation_uploads": folder_stats(app.config["INVESTIGATION_UPLOADS_FOLDER"]),
            "database_bytes": db_size,
        }

        return render_template(
            "settings.html",
            active_page="settings",
            table_counts=table_counts,
            total_records=sum(table_counts.values()),
            storage_info=storage_info,
            allowed_extensions=", ".join(sorted(app.config["ALLOWED_EXTENSIONS"])),
        )

    @app.route("/healthz")
    def healthz():
        """Unauthenticated health check endpoint for platform probes (e.g. Render)."""
        return jsonify({"status": "ok"}), 200

    return app


app = create_app()

if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", 5000)),
        debug=False,
    )
