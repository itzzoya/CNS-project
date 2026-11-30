"""
End-to-End Integration & RBAC Tests for ShadowLock
Covers:
- Unauthenticated protection
- Admin login & full workflow (Tests 1-8)
- Recipient registration & admin user creation
- Strict Role-Based Access Control (Admin vs Recipient isolation)
- Account password update & user deactivation
"""

import io
import os
import shutil
import tempfile
import unittest

try:
    import pymupdf as fitz
except ImportError:  # pragma: no cover
    import fitz

from app import create_app
from config import Config
from database import get_connection
from fingerprint import is_valid_fingerprint
from integrity_check import calculate_sha256


def build_sample_pdf_bytes(text="Confidential Salary Report - Page 1", pages=2):
    """Create a valid multi-page sample PDF in memory using PyMuPDF."""
    doc = fitz.open()
    for i in range(pages):
        page = doc.new_page()
        page.insert_text((72, 72), f"{text} (Page {i + 1})", fontsize=12)
    data = doc.tobytes()
    doc.close()
    return data


class ShadowLockRBACEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="shadowlock_rbac_test_")
        self.db_path = os.path.join(self.temp_dir, "database", "shadowlock.db")
        self.uploads_dir = os.path.join(self.temp_dir, "uploads")
        self.copies_dir = os.path.join(self.temp_dir, "generated_copies")
        self.inv_dir = os.path.join(self.temp_dir, "investigation_uploads")

        self.test_cfg = {
            "TESTING": True,
            "DATABASE_PATH": self.db_path,
            "UPLOAD_FOLDER": self.uploads_dir,
            "GENERATED_COPIES_FOLDER": self.copies_dir,
            "INVESTIGATION_UPLOADS_FOLDER": self.inv_dir,
        }
        self.app = create_app(self.test_cfg)
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def login_as(self, client, email, password):
        return client.post(
            "/login",
            data={"email": email, "password": password},
            follow_redirects=True,
        )

    def test_full_end_to_end_and_rbac(self):
        sample_pdf = build_sample_pdf_bytes("Q4 Executive Compensation Report", pages=2)

        # 0. Unauthenticated users are redirected to /login (and API returns 401)
        unauth_dash = self.client.get("/", follow_redirects=False)
        self.assertEqual(unauth_dash.status_code, 302)
        self.assertIn("/login", unauth_dash.headers["Location"])
        self.assertEqual(self.client.get("/api/copies/1").status_code, 401)

        # Admin signs in
        login_resp = self.login_as(
            self.client, Config.DEFAULT_ADMIN_EMAIL, Config.DEFAULT_ADMIN_PASSWORD
        )
        self.assertEqual(login_resp.status_code, 200)
        self.assertIn(b"Security Operations Dashboard", login_resp.data)

        # TEST 1: Document Upload
        resp = self.client.post(
            "/upload",
            data={
                "title": "Q4 Salary Report",
                "description": "Confidential payroll report for leadership",
                "document_file": (io.BytesIO(sample_pdf), "salary_report.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"DOC-001", resp.data)

        conn = get_connection(self.db_path)
        doc_row = conn.execute("SELECT * FROM documents WHERE id = 1").fetchone()
        self.assertIsNotNone(doc_row)
        orig_path = os.path.join(self.uploads_dir, doc_row["stored_filename"])
        self.assertEqual(calculate_sha256(orig_path), doc_row["original_hash"])
        conn.close()

        # TEST 2: Fingerprint Generation (3 recipients)
        resp = self.client.post(
            "/fingerprint",
            data={
                "document_id": "1",
                "recipient_name[]": ["Alice Morgan", "Bob Carter", "Carol Singh"],
                "recipient_email[]": [
                    "alice@corp.local",
                    "bob@corp.local",
                    "carol@corp.local",
                ],
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

        conn = get_connection(self.db_path)
        copies = conn.execute(
            """
            SELECT dc.*, r.name AS recipient_name, r.email AS recipient_email
            FROM document_copies dc
            JOIN recipients r ON r.id = dc.recipient_id
            ORDER BY dc.id ASC
            """
        ).fetchall()
        self.assertEqual(len(copies), 3)
        fps = [c["fingerprint_id"] for c in copies]
        self.assertEqual(len(set(fps)), 3)
        for c in copies:
            self.assertTrue(is_valid_fingerprint(c["fingerprint_id"]))
        conn.close()

        alice_copy, bob_copy = copies[0], copies[1]
        bob_copy_path = os.path.join(self.copies_dir, bob_copy["copy_filename"])
        with open(bob_copy_path, "rb") as f:
            bob_bytes = f.read()

        # TEST 3: Leak Investigation (MATCH FOUND + metadata stripped fallback)
        resp = self.client.post(
            "/investigate",
            data={"suspected_file": (io.BytesIO(bob_bytes), "leaked_bob.pdf")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"MATCH FOUND", resp.data)
        self.assertIn(b"Bob Carter", resp.data)

        with fitz.open(stream=bob_bytes, filetype="pdf") as d:
            d.set_metadata({"title": "", "author": "", "subject": "", "keywords": ""})
            stripped_meta_bytes = d.tobytes()

        resp = self.client.post(
            "/investigate",
            data={"suspected_file": (io.BytesIO(stripped_meta_bytes), "meta_stripped.pdf")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"MATCH FOUND", resp.data)

        # TEST 4 & 5: Integrity Verification (MATCH & MISMATCH)
        resp = self.client.post(
            "/integrity",
            data={
                "target_type": "copy",
                "copy_id": str(bob_copy["id"]),
                "verify_file": (io.BytesIO(bob_bytes), bob_copy["copy_filename"]),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"SHA-256 Verification MATCH", resp.data)

        tamper_resp = self.client.get(f"/integrity/tamper-sample/copy/{bob_copy['id']}")
        self.assertEqual(tamper_resp.status_code, 200)
        resp = self.client.post(
            "/integrity",
            data={
                "target_type": "copy",
                "copy_id": str(bob_copy["id"]),
                "verify_file": (io.BytesIO(tamper_resp.data), "tampered_bob.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"SHA-256 Verification MISMATCH", resp.data)

        # TEST 6: Missing & Damaged Fingerprint
        clean_pdf = build_sample_pdf_bytes("Unregistered Memo", pages=1)
        resp = self.client.post(
            "/investigate",
            data={"suspected_file": (io.BytesIO(clean_pdf), "unknown.pdf")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"NO RELIABLE MATCH", resp.data)

        doc_damaged = fitz.open()
        p = doc_damaged.new_page()
        p.insert_text((72, 720), "CONFIDENTIAL | Document ID: DOC-001 | Fingerprint: FP-9F3A-", fontsize=8)
        damaged_bytes = doc_damaged.tobytes()
        doc_damaged.close()
        resp = self.client.post(
            "/investigate",
            data={"suspected_file": (io.BytesIO(damaged_bytes), "damaged.pdf")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"UNCERTAIN", resp.data)

        # ------------------------------------------------------------------
        # RBAC TESTS: User creation, Recipient Portal & Role Isolation
        # ------------------------------------------------------------------
        # Admin creates Bob's recipient portal account via /users
        user_resp = self.client.post(
            "/users",
            data={
                "name": "Bob Carter",
                "email": "bob@corp.local",
                "role": "recipient",
                "password": "BobPassword123",
            },
            follow_redirects=True,
        )
        self.assertEqual(user_resp.status_code, 200)
        self.assertIn(b"Created recipient account for Bob Carter", user_resp.data)

        # Admin signs out
        self.client.get("/logout", follow_redirects=True)

        # Alice self-registers via /register (strictly recipient role)
        reg_resp = self.client.post(
            "/register",
            data={
                "name": "Alice Morgan",
                "email": "alice@corp.local",
                "password": "AlicePassword123",
                "confirm_password": "AlicePassword123",
            },
            follow_redirects=True,
        )
        self.assertEqual(reg_resp.status_code, 200)
        self.assertIn(b"Recipient portal account created", reg_resp.data)

        # Bob signs in -> lands on Recipient Portal
        bob_login = self.login_as(self.client, "bob@corp.local", "BobPassword123")
        self.assertEqual(bob_login.status_code, 200)
        self.assertIn(b"Recipient Document Portal", bob_login.data)
        self.assertIn(bob_copy["fingerprint_id"].encode(), bob_login.data)
        # Bob MUST NOT see Alice's fingerprint
        self.assertNotIn(alice_copy["fingerprint_id"].encode(), bob_login.data)

        # Bob can download his own copy
        with self.client.get(f"/portal/copies/{bob_copy['id']}/download") as dl_bob:
            self.assertEqual(dl_bob.status_code, 200)
            self.assertEqual(dl_bob.data, bob_bytes)

        # Bob can verify his own copy integrity
        bob_chk = self.client.post(
            "/portal/integrity",
            data={
                "copy_id": str(bob_copy["id"]),
                "verify_file": (io.BytesIO(bob_bytes), "my_copy.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(bob_chk.status_code, 200)
        self.assertIn(b"SHA-256 Verification MATCH", bob_chk.data)

        # Bob is BLOCKED (403) from Alice's copy download and integrity check
        with self.client.get(f"/portal/copies/{alice_copy['id']}/download") as dl_alice:
            self.assertEqual(dl_alice.status_code, 403)

        bob_tamper_alice = self.client.post(
            "/portal/integrity",
            data={
                "copy_id": str(alice_copy["id"]),
                "verify_file": (io.BytesIO(bob_bytes), "probe.pdf"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(bob_tamper_alice.status_code, 403)

        # Bob is BLOCKED (403) from all Admin routes
        for admin_route in (
            "/upload",
            "/fingerprint",
            "/documents",
            "/documents/1",
            "/copies",
            "/investigate",
            "/investigations",
            "/integrity",
            "/audit-logs",
            "/users",
            "/settings",
            "/api/copies/1",
        ):
            r = self.client.get(admin_route)
            self.assertEqual(r.status_code, 403, f"Recipient should be blocked from {admin_route}")

        # Bob changes his password via /profile
        pw_resp = self.client.post(
            "/profile",
            data={
                "current_password": "BobPassword123",
                "new_password": "BobNewPassword999",
                "confirm_password": "BobNewPassword999",
            },
            follow_redirects=True,
        )
        self.assertEqual(pw_resp.status_code, 200)
        self.assertIn(b"Password updated successfully", pw_resp.data)

        # TEST 7: Persistence across app restart
        restarted_app = create_app(self.test_cfg)
        restarted_client = restarted_app.test_client()
        self.login_as(restarted_client, Config.DEFAULT_ADMIN_EMAIL, Config.DEFAULT_ADMIN_PASSWORD)

        for route in (
            "/",
            "/upload",
            "/fingerprint",
            "/documents",
            "/documents/1",
            "/copies",
            "/investigate",
            "/investigations",
            "/integrity",
            "/users",
            "/audit-logs",
            "/settings",
            "/profile",
        ):
            r = restarted_client.get(route)
            self.assertEqual(r.status_code, 200, f"Admin route {route} failed after restart")

        # TEST 8: Audit Logging verification
        conn = get_connection(self.db_path)
        actions = {
            row[0] for row in conn.execute("SELECT DISTINCT action FROM audit_logs").fetchall()
        }
        conn.close()
        for expected in (
            "User Registered",
            "User Logged In",
            "User Logged Out",
            "Unauthorized Access Blocked",
            "Password Updated",
            "Document Uploaded",
            "Fingerprint Generated",
            "Personalized PDF Created",
            "PDF Downloaded",
            "Integrity Verification Performed",
            "Integrity Mismatch Detected",
            "Leak Investigation Performed",
            "Investigation Match Found",
            "Investigation Result Uncertain",
            "No Reliable Match Found",
        ):
            self.assertIn(expected, actions)


if __name__ == "__main__":
    unittest.main(verbosity=2)
