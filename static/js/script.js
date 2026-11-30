/**
 * ShadowLock Frontend Interactions
 * Handles sidebar navigation on mobile, file dropzones, loading indicators,
 * dynamic recipient rows, copy-to-clipboard buttons, and Copy Details modal.
 */

document.addEventListener("DOMContentLoaded", function () {
    // 1. Mobile sidebar toggle
    const sidebar = document.getElementById("slSidebar");
    const toggleBtn = document.getElementById("sidebarToggleBtn");
    if (sidebar && toggleBtn) {
        toggleBtn.addEventListener("click", function () {
            sidebar.classList.toggle("open");
        });
        document.addEventListener("click", function (e) {
            if (
                window.innerWidth < 992 &&
                sidebar.classList.contains("open") &&
                !sidebar.contains(e.target) &&
                !toggleBtn.contains(e.target)
            ) {
                sidebar.classList.remove("open");
            }
        });
    }

    // 2. Loading overlay for PDF processing forms
    const loadingOverlay = document.getElementById("slLoadingOverlay");
    const loadingText = document.getElementById("slLoadingMessage");
    document.querySelectorAll("form[data-loading-form]").forEach(function (form) {
        form.addEventListener("submit", function () {
            if (loadingOverlay) {
                const msg = form.getAttribute("data-loading-message") || "Processing PDF securely...";
                if (loadingText) {
                    loadingText.textContent = msg;
                }
                loadingOverlay.classList.add("show");
            }
        });
    });

    // 3. Drag-and-drop dropzone feedback
    document.querySelectorAll(".sl-dropzone").forEach(function (zone) {
        const input = zone.querySelector('input[type="file"]');
        const label = zone.querySelector(".sl-dropzone-filename");
        if (!input) return;

        const updateLabel = function () {
            if (input.files && input.files.length > 0 && label) {
                const file = input.files[0];
                const sizeKB = (file.size / 1024).toFixed(1);
                label.innerHTML = `<span class="text-info fw-semibold">${escapeHtml(file.name)}</span> <span class="text-secondary">(${sizeKB} KB)</span>`;
            }
        };

        input.addEventListener("change", updateLabel);
        zone.addEventListener("dragover", function (e) {
            e.preventDefault();
            zone.classList.add("dragover");
        });
        zone.addEventListener("dragleave", function () {
            zone.classList.remove("dragover");
        });
        zone.addEventListener("drop", function () {
            zone.classList.remove("dragover");
            setTimeout(updateLabel, 50);
        });
    });

    // 4. Dynamic recipient rows on Generate Fingerprints page
    const recipientContainer = document.getElementById("recipientRowsContainer");
    const addRecipientBtn = document.getElementById("addRecipientRowBtn");
    if (recipientContainer && addRecipientBtn) {
        const updateRemoveButtons = function () {
            const rows = recipientContainer.querySelectorAll(".recipient-row");
            rows.forEach(function (row) {
                const btn = row.querySelector(".remove-recipient-btn");
                if (btn) {
                    btn.disabled = rows.length <= 1;
                }
            });
        };

        addRecipientBtn.addEventListener("click", function () {
            const template = document.createElement("div");
            template.className = "row g-2 align-items-center mb-2 recipient-row";
            template.innerHTML = `
                <div class="col-md-5">
                    <input type="text" name="recipient_name[]" class="form-control" placeholder="Recipient Full Name" required>
                </div>
                <div class="col-md-6">
                    <input type="email" name="recipient_email[]" class="form-control" placeholder="recipient@organization.com" required>
                </div>
                <div class="col-md-1 text-end">
                    <button type="button" class="btn btn-outline-danger btn-sm w-100 remove-recipient-btn" title="Remove row">
                        <i class="bi bi-trash"></i>
                    </button>
                </div>
            `;
            recipientContainer.appendChild(template);
            updateRemoveButtons();
        });

        recipientContainer.addEventListener("click", function (e) {
            const btn = e.target.closest(".remove-recipient-btn");
            if (!btn) return;
            const rows = recipientContainer.querySelectorAll(".recipient-row");
            if (rows.length > 1) {
                btn.closest(".recipient-row").remove();
                updateRemoveButtons();
            }
        });

        updateRemoveButtons();
    }

    // 5. Copy-to-clipboard triggers
    document.querySelectorAll("[data-copy-text]").forEach(function (btn) {
        btn.addEventListener("click", function () {
            const text = btn.getAttribute("data-copy-text");
            if (!text) return;
            navigator.clipboard.writeText(text).then(function () {
                const original = btn.innerHTML;
                btn.innerHTML = '<i class="bi bi-check2 text-success"></i>';
                setTimeout(function () {
                    btn.innerHTML = original;
                }, 1400);
            });
        });
    });

    // 6. Copy Details Modal loader
    const copyModalEl = document.getElementById("copyDetailsModal");
    if (copyModalEl) {
        const copyModal = new bootstrap.Modal(copyModalEl);
        const modalBody = document.getElementById("copyDetailsModalBody");

        document.querySelectorAll(".view-copy-details-btn").forEach(function (btn) {
            btn.addEventListener("click", function () {
                const copyId = btn.getAttribute("data-copy-id");
                modalBody.innerHTML = '<div class="text-center py-4 text-secondary">Loading copy metadata...</div>';
                copyModal.show();

                fetch(`/api/copies/${encodeURIComponent(copyId)}`)
                    .then((resp) => {
                        if (!resp.ok) throw new Error("Failed to load copy details.");
                        return resp.json();
                    })
                    .then((data) => {
                        const checkHtml = data.latest_integrity_check
                            ? `<span class="sl-badge ${data.latest_integrity_check.result === 'MATCH' ? 'sl-badge-success' : 'sl-badge-danger'}">${escapeHtml(data.latest_integrity_check.result)}</span> <small class="text-secondary ms-2">${escapeHtml(data.latest_integrity_check.checked_at)}</small>`
                            : '<span class="text-secondary">Not verified yet</span>';

                        modalBody.innerHTML = `
                            <div class="row g-3">
                                <div class="col-md-6">
                                    <div class="small text-secondary">Copy ID</div>
                                    <div class="fw-semibold font-mono text-info">${escapeHtml(data.copy_code)}</div>
                                </div>
                                <div class="col-md-6">
                                    <div class="small text-secondary">Fingerprint ID</div>
                                    <div class="fw-semibold font-mono text-warning">${escapeHtml(data.fingerprint_id)}</div>
                                </div>
                                <div class="col-md-6">
                                    <div class="small text-secondary">Document</div>
                                    <div class="fw-semibold">${escapeHtml(data.document_title)} (${escapeHtml(data.doc_code)})</div>
                                </div>
                                <div class="col-md-6">
                                    <div class="small text-secondary">Created At</div>
                                    <div>${escapeHtml(data.created_at)}</div>
                                </div>
                                <div class="col-md-6">
                                    <div class="small text-secondary">Recipient Name</div>
                                    <div class="fw-semibold">${escapeHtml(data.recipient_name)}</div>
                                </div>
                                <div class="col-md-6">
                                    <div class="small text-secondary">Recipient Email</div>
                                    <div>${escapeHtml(data.recipient_email)}</div>
                                </div>
                                <div class="col-12">
                                    <div class="small text-secondary">Generated Filename</div>
                                    <div class="font-mono small">${escapeHtml(data.copy_filename)}</div>
                                </div>
                                <div class="col-12">
                                    <div class="small text-secondary">Copy SHA-256 Reference Hash</div>
                                    <div class="sl-hash-pill w-100">${escapeHtml(data.copy_hash)}</div>
                                </div>
                                <div class="col-12">
                                    <div class="small text-secondary mb-1">Latest Integrity Check</div>
                                    <div>${checkHtml}</div>
                                </div>
                            </div>
                        `;
                    })
                    .catch((err) => {
                        modalBody.innerHTML = `<div class="alert alert-danger mb-0">${escapeHtml(err.message)}</div>`;
                    });
            });
        });
    }

    // 7. Integrity target selector toggle (document vs copy)
    const targetRadios = document.querySelectorAll('input[name="target_type"]');
    const docSelectWrap = document.getElementById("integrityDocSelectWrap");
    const copySelectWrap = document.getElementById("integrityCopySelectWrap");
    const tamperTestBtn = document.getElementById("downloadTamperSampleBtn");
    const docSelect = document.getElementById("integrityDocumentSelect");
    const copySelect = document.getElementById("integrityCopySelect");

    function syncIntegrityTargets() {
        const selected = document.querySelector('input[name="target_type"]:checked');
        if (!selected) return;
        const mode = selected.value;

        if (docSelectWrap && copySelectWrap) {
            docSelectWrap.classList.toggle("d-none", mode !== "document");
            copySelectWrap.classList.toggle("d-none", mode !== "copy");
        }

        if (tamperTestBtn) {
            const targetId = mode === "copy" ? (copySelect && copySelect.value) : (docSelect && docSelect.value);
            if (targetId) {
                tamperTestBtn.href = `/integrity/tamper-sample/${mode}/${targetId}`;
                tamperTestBtn.classList.remove("disabled");
            } else {
                tamperTestBtn.href = "#";
                tamperTestBtn.classList.add("disabled");
            }
        }
    }

    if (targetRadios.length > 0) {
        targetRadios.forEach((r) => r.addEventListener("change", syncIntegrityTargets));
        if (docSelect) docSelect.addEventListener("change", syncIntegrityTargets);
        if (copySelect) copySelect.addEventListener("change", syncIntegrityTargets);
        syncIntegrityTargets();
    }
});

function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}
