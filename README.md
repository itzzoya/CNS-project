# ShadowLock (RBAC Edition) – Cryptography-Based Digital Fingerprinting and Data Leak Investigation System

## 1. Project Introduction

**ShadowLock (RBAC Edition)** extends the ShadowLock document security and leak forensics platform with **Role-Based Access Control (Admin & Recipient roles)**. Organizations can register confidential PDF documents, issue uniquely fingerprinted copies to authorized recipients, let recipients securely log in to download and verify only their own copies, verify file integrity using **SHA-256**, and investigate suspected leaked documents.

*(The original single-admin backup remains untouched at `C:\ShadowLock`.)*

---

## 2. Roles & Access Control

### Administrator (`role = 'admin'`)
- Full access to all 10 admin modules:
  1. **Dashboard** (`/`)
  2. **Upload Document** (`/upload`)
  3. **Generate Fingerprints** (`/fingerprint`)
  4. **Registered Documents** (`/documents`)
  5. **Distributed Copies** (`/copies`)
  6. **Investigate Leak** (`/investigate`, `/investigations`)
  7. **Integrity Verification** (`/integrity`)
  8. **Users & Roles** (`/users`) — create Admin/Recipient accounts, prefill logins for existing recipients, activate/deactivate users
  9. **Audit Logs** (`/audit-logs`)
  10. **Settings** (`/settings`)
- Default bootstrap admin credentials (created automatically on first run if no admin exists):
  - **Email:** `admin@shadowlock.local` (override with `SHADOWLOCK_ADMIN_EMAIL`)
  - **Password:** `Admin@123` (override with `SHADOWLOCK_ADMIN_PASSWORD`, or update via **Account & Password** at `/profile`)

### Recipient (`role = 'recipient'`)
- Restricted to the **Recipient Portal**:
  1. **My Assigned Copies** (`/portal`) — views and downloads **only** the fingerprinted PDF copies assigned to their email/recipient record.
  2. **Verify My Copy** (`/portal/integrity`) — verifies SHA-256 integrity of their own assigned copies.
  3. **Account & Password** (`/profile`) — changes their own password.
- Blocked (`403 Forbidden`) from all admin routes and from downloading or verifying another recipient's copy. Unauthorized access attempts are recorded in `audit_logs`.
- Recipients can either be created by an Administrator on `/users` or self-register at `/register` (self-registration always assigns the `recipient` role).

---

## 3. Core Security & Cryptographic Design

- **Unique Fingerprints (`fingerprint.py`):** CSPRNG via Python `secrets.token_hex(4).upper()` (`FP-XXXX-XXXX`), checked for uniqueness in SQLite and embedded via **PyMuPDF** as a per-page footer watermark (`CONFIDENTIAL | Document ID: DOC-001 | Fingerprint: FP-XXXX-XXXX`) and PDF metadata (`keywords` & `subject`).
- **SHA-256 Integrity (`integrity_check.py`):** Chunked 64 KB `hashlib.sha256` hashing and constant-time comparison (`secrets.compare_digest`) to detect file modifications (`MATCH` / `MISMATCH`).
- **Authentication:** Salted password hashes via `werkzeug.security.generate_password_hash` / `check_password_hash` and `HttpOnly` Flask session cookies.
- **No Digital Signatures / PKI:** No RSA, Ed25519, or asymmetric key pairs are used.

---

## 4. Known Limitations

1. **Copy Attribution vs. Individual Attribution:** A matching fingerprint identifies which registered copy was leaked, not conclusively the person who leaked it.
2. **Watermark & Metadata Removal:** Visible footer watermarks and PDF metadata can be edited, cropped, or stripped via PDF software or rasterization.
3. **SHA-256 Sensitivity:** Any modification—even benign re-saving—changes the SHA-256 hash and produces a `MISMATCH`.

---

## 5. How to Run & Test (`C:\ShadowLock_RBAC`)

### Windows PowerShell

```powershell
cd C:\ShadowLock_RBAC
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### Run Automated End-to-End & RBAC Tests

```powershell
cd C:\ShadowLock_RBAC
python -m unittest test_shadowlock.py -v
```
