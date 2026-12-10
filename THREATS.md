# TrustVault — Threat Model & Security Verification (`THREATS.md`)

This document details the security threats addressed by TrustVault, concrete attack scenarios, backend defense mechanisms, automated test cases, expected outcomes, **actual verified test results** from executing `npm test`, and honest remaining deployment notes.

---

## 1. Threat Matrix & Defenses

### Threat 1: Insecure Direct Object Reference (IDOR) & Direct API Bypass (G1)
- **Attack Scenario**: Authenticated attacker (User B) guesses or intercepts a document UUID belonging to User A and sends direct HTTP requests to `GET /api/documents/:id`, `/view`, or `/download` using `curl` or modified client code, bypassing frontend UI hiding.
- **Prevention**:
  - `requireDocumentAccess` middleware runs on every document route after `requireAuth`.
  - Validates UUID syntax before querying PostgreSQL (`isValidUuid`).
  - Verifies `documents.owner_id === req.user.id` or an active (`revoked_at IS NULL`) row in `permissions` for `(document_id, req.user.id)`.
  - Documents are never exposed via public URLs, static directories, or duplicate recipient copies.
- **Test Cases**:
  - User B and unrelated User C request User A's private document via `/api/documents/:id`, `/view`, and `/download`.
  - User B probes random UUIDs, another private document owned by User A, and path traversal payloads.
- **Expected Result**: `401` when unauthenticated; `403 Forbidden` for unauthorized owned UUIDs; `404 Not Found` for unknown or malformed IDs; `0` audit entries recorded for denied attempts.

### Threat 2: Post-Revocation Access, Stale Browser Views, & Stale Signed URLs (G2)
- **Attack Scenario**: User B previously had valid `VIEW` or `DOWNLOAD` access, kept the viewer open or bookmarked the exact document ID and URLs, and attempts to reuse them immediately after Owner User A revokes access.
- **Prevention**:
  - Revocation atomically updates `permissions.revoked_at = NOW()` inside a PostgreSQL transaction without affecting the owner's document.
  - Zero public URLs and zero long-lived presigned S3 URLs are ever issued.
  - Every `/api/documents/*` route verifies `permissions.revoked_at IS NULL` live in PostgreSQL and sends `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Accept-Ranges: none`.
  - The in-app document viewer re-verifies active server authorization (`GET /api/documents/:id`, logging `0` extra `VIEW` audits) on tab focus, PDF page navigation, and periodically while open—purging in-memory bytes immediately on `403`/`404`.
- **Test Cases**:
  - Owner revokes User B's permission via `POST /api/documents/:id/revoke`.
  - User B immediately calls `/api/documents/:id`, `/view`, `/download`, and `/api/documents/shared`.
  - Owner verifies uninterrupted access to `/mine`, `/:id`, `/view`, and `/download` after revoking User B.
- **Expected Result**: All recipient endpoints immediately return `403 Forbidden` and the document vanishes from `/api/documents/shared`, while owner access remains completely unaffected.

### Threat 3: Privilege Escalation from VIEW to DOWNLOAD (G3)
- **Attack Scenario**: User B is granted `VIEW`-only access and calls `GET /api/documents/:id/download` directly, or tries to self-upgrade via `POST /share` or `PATCH /permissions/:id`.
- **Prevention**:
  - `requireDocumentAccess('DOWNLOAD')` explicitly requires `activePerm.permission === 'DOWNLOAD'` and rejects `VIEW` with `403 Forbidden`.
  - Share and permission-change endpoints enforce `requireDocumentAccess('OWNER_ONLY')`.
  - PDFs render in-app via `<canvas>` (`PdfCanvasViewer`) with no `<iframe>`, `<embed>`, or native browser download button.
- **Test Cases**:
  - User B (`VIEW`) calls `/view` (`200`) and `/download` (`403`), and attempts self-upgrade (`403`).
  - Owner upgrades User B to `DOWNLOAD`; User B calls `/download` (`200`, `Content-Disposition: attachment`).

### Threat 4: Unauthorized Owner-Only Operations (G4)
- **Attack Scenario**: Non-owner User B (even with active `DOWNLOAD` access) or unrelated User C attempts to share, revoke, read document audit logs, or delete User A's document.
- **Prevention**:
  - `POST /share`, `PATCH /permissions/:uid`, `POST /revoke`, `DELETE /permissions/:uid`, `DELETE /:id`, and `GET /:id/audit` enforce `requireDocumentAccess('OWNER_ONLY')` (allowing only the document owner or an explicitly authorized `ADMIN`).
  - `GET /api/audit?documentId=:id` enforces document ownership for non-admin callers.
- **Test Cases**:
  - Non-owner User B (`DOWNLOAD`) and unrelated User C are rejected (`403`) on all management endpoints.
  - Explicitly authorized `ADMIN` succeeds (`200`) on share, revoke, and delete, recording 1 audit entry per action.

### Threat 5: Audit Log Tampering, Deletion, Hiding, or Inflation (G5)
- **Attack Scenario**: Tampering with, hiding, clearing, or deleting historical `audit_logs` rows via application UI/APIs (even by an administrator) or SQL, triggering silent cascade deletion when deleting a document, or inflating `VIEW`/`DOWNLOAD` counts via `HEAD` or byte-range probes.
- **Prevention**:
  - Every successful `LOGIN`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, and `DELETE` commits atomically inside `db.transaction` with `appendAuditLog` serialized via `pg_advisory_xact_lock(74829103)`.
  - Audit logs are **permanently preserved and visible** to authorized reviewers (document owners and administrators): there is no UI Clear Logs action, no `POST /api/audit/clear` endpoint, no `PUT`/`PATCH`/`DELETE` audit endpoint, and no watermark filtering in `GET /api/audit`. Neither ordinary users nor administrators can clear, hide, modify, or delete audit entries through the application.
  - `HEAD` requests on `/view` and `/download` return `405` before logging; `Accept-Ranges: none` prevents multi-range audit inflation.
  - Foreign keys use `ON DELETE RESTRICT`; document deletion uses soft-delete (`deleted_at`) after removing the private binary blob so audit history is permanently retained.
  - PostgreSQL triggers `trg_audit_logs_no_update_delete` (`BEFORE UPDATE OR DELETE`) and `trg_audit_logs_no_truncate` (`BEFORE TRUNCATE`) raise SQLSTATE `42501` on any `UPDATE`, `DELETE`, or `TRUNCATE`, reinforced by least-privilege runtime database permissions.
  - `verifyAuditChainEntries` recomputes SHA-256 over canonical JSON payloads + `previousHash` across ordered `sequence_number` rows (`GET /api/audit/verify`).
- **Test Cases**:
  - Verify exact `1:1` audit counts per successful action and `0` on failed/denied/`HEAD` requests.
  - Verify `POST /api/audit/clear`, `GET /api/audit/security-events`, `PUT`, `PATCH`, and `DELETE` requests against `/api/audit*` are rejected with `404` for all roles, including `ADMIN`.
  - Verify `GET /api/audit` returns historical and newly created audit records permanently.
  - Execute direct SQL `UPDATE`, `DELETE`, and `TRUNCATE` against `audit_logs` (all rejected) and verify PostgreSQL immutability triggers (`trg_audit_logs_no_update_delete`, `trg_audit_logs_no_truncate`) are active in `pg_trigger`.
  - Run live `GET /api/audit/verify` (`valid: true`) and tamper detection on modified payload, metadata, broken link, deleted middle entry, and reordered snapshots (`valid: false`).

### Threat 6: Credential Stuffing, Brute Force, & Registration Abuse
- **Attack Scenario**: Automated bots brute-force a user's password across rotating IP addresses, spray passwords from a single IP across many accounts, flood `/api/auth/register` with spam or email-probing requests, or brute-force `ADMIN_SETUP_SECRET` on `/api/admin/bootstrap`.
- **Prevention**:
  - Server-side rate limiting middleware (`src/server/middleware/rateLimit.ts`) enforces **both IP-based and account-based** limits and returns **HTTP `429 Too Many Requests`** with `Retry-After` and `X-RateLimit-*` headers:
    - `POST /api/auth/login`: max `20` attempts per IP per 15-minute window (`AUTH_LOGIN_IP_MAX`) AND max `5` failed login attempts per email account per 15-minute window (`AUTH_LOGIN_ACCOUNT_MAX`), cleared upon a valid login.
    - `POST /api/auth/register`: max `10` attempts per IP per 15-minute window (`AUTH_REGISTER_IP_MAX`) AND max `3` attempts per email account per 15-minute window (`AUTH_REGISTER_ACCOUNT_MAX`).
    - `POST /api/admin/bootstrap`: max `5` attempts per IP per 15-minute window (`ADMIN_BOOTSTRAP_IP_MAX`).
  - `GET /api/auth/users/lookup` is restricted to `ADMIN` users (`requireAdmin`) to prevent standard-user email enumeration.
- **Test Cases**:
  - Valid login succeeds (`200`) and clears prior failed attempts.
  - 5 failed logins across rotating IPs for the same email trigger `429` on the 6th attempt.
  - 20 login attempts from the same IP across distinct emails trigger `429` on the 21st attempt.
  - Account-based (4th attempt on same email across rotating IPs) and IP-based (11th attempt from same IP) registration floods trigger `429`.

### Threat 7: Unauthorized Administrator Privilege Takeover
- **Attack Scenario**: An arbitrary first registered user claims `ADMIN` privileges before the operator configures the system, or a second user reuses `ADMIN_SETUP_SECRET` after initial setup has already completed.
- **Prevention**:
  - `POST /api/admin/bootstrap` strictly requires a strong server-side `ADMIN_SETUP_SECRET` environment variable (minimum `16` characters); if unset or too short, admin bootstrap is completely disabled (`403`).
  - Secret comparison hashes both inputs with SHA-256 and compares with `crypto.timingSafeEqual` (preventing both value and length timing leaks).
  - `ADMIN_SETUP_SECRET` is never exposed in client code, API responses, error messages, or logs.
  - Setup is strictly **one-time only**: serialized with `pg_advisory_xact_lock(74829104)`, once any `ADMIN` exists in PostgreSQL, all subsequent `/api/admin/bootstrap` calls are permanently rejected (`403`) even with the valid secret.
- **Test Cases**:
  - Unset or weak (<16 char) `ADMIN_SETUP_SECRET` rejects claims (`403`).
  - Missing/wrong secrets return `403` without leaking the secret; repeated guesses hit `429`.
  - Valid secret promotes the first authorized account (`200`), and a second user presenting the exact same valid secret is permanently rejected (`403`).

### Threat 8: Malicious Uploads, Spoofed Legacy `.doc` Files, Session Hijacking, & CSRF
- **Attack Scenario**: Uploading Windows (`MZ`), Linux (`ELF`), Mach-O binaries, `#!` scripts, plain text, HTML, ZIPs, or truncated headers renamed with a `.doc` or `.pdf` extension; stealing cookies via XSS; cross-origin state-changing requests.
- **Prevention**:
  - Server-side file validation (`src/server/utils/fileValidation.ts`) enforces extension allowlist (`.pdf`, `.doc`, `.docx`, `.txt`), MIME allowlist, 10 MB size cap, executable rejection (`MZ`, `ELF`, Mach-O, `#!` on non-text), and strict binary format signatures:
    - `.pdf`: `%PDF-` header.
    - `.doc`: strict OLE2 Compound File Binary Format (CFBF) validation — minimum 512-byte header sector, exact 8-byte signature `D0 CF 11 E0 A1 B1 1A E1`, valid CFBF major version (`0x0003` or `0x0004` at bytes 26–27), and little-endian byte-order marker (`FE FF` at bytes 28–29).
    - `.docx`: ZIP `PK` signature.
    - `.txt`: binary null-byte rejection.
  - Session tokens are 256-bit random values stored only as SHA-256 hashes in PostgreSQL `sessions` and sent via `HttpOnly` cookies (`Secure; SameSite=None; Partitioned` over HTTPS).
  - `csrfProtection` validates same-origin `Origin` headers (and `Referer` host fallback when `Origin` is omitted) on mutating `/api/*` requests.
- **Test Cases**:
  - Genuine 512+ byte OLE2 `.doc` upload succeeds (`201`) and streams back identically.
  - Plain text, `MZ` exe, `ELF`, Mach-O, `#!` script, ZIP, PDF, truncated 8-byte OLE2 header, and corrupted byte-order marker renamed to `.doc` are all rejected (`400`).

---

## 2. Remaining Production Deployment Notes

- **Multi-instance rate-limit store**: The current rate limiter uses an in-memory sliding-window store per Node process. In a horizontally scaled multi-container deployment, back the same interface with Redis or PostgreSQL so rate limits share state across replicas.
- **Optional encryption & external S3 storage**: Configure `VAULT_ENCRYPTION_KEY` (64 hex chars) to enable application-layer AES-256-GCM encryption on top of database encryption at rest, and configure private `S3_*` credentials if storing binaries in an external private S3/R2/MinIO bucket.
- **Browser-side limits of VIEW-only rendering**: While `/download` is strictly enforced on the server (`403`) and the in-app canvas viewer removes native download controls, no web browser can prevent OS screenshots or DevTools inspection of rendered pixels.

---

## 3. Actual Automated Test Results

Executed command:

```bash
npm test -- --verbose
```

Recorded output from the live Jest + Supertest run against the real Express backend and Cloud SQL PostgreSQL database:

```text
PASS tests/passwordReset.test.ts
PASS tests/hardening.test.ts
PASS tests/security.test.ts
PASS tests/g2g3PermissionsRevocation.test.ts
PASS tests/workflow.test.ts
PASS tests/sharedDeleteAndAuditManagement.test.ts
  Shared Documents Deletion & Secure Audit Log Management
    Shared Documents Deletion & Recipient Removal
      ✓ Recipient can remove a shared document from their own list without deleting the original owner document or affecting other recipients
      ✓ Owner deleting a shared document revokes access for all recipients and blocks all old links and API requests
    Audit Logs Permanent Immutability & Visibility
      ✓ Obsolete POST /api/audit/clear and GET /api/audit/security-events endpoints are permanently removed for all roles
      ✓ Audit logs remain permanently visible and protected against modification or deletion at both API and PostgreSQL layers
PASS tests/g5AuditTrail.test.ts
  G5 — Tamper-Evident Append-Only Audit Trail Verification
    ✓ Requirement 3: Each document action (UPLOAD, SHARE, VIEW, DOWNLOAD, REVOKE) creates exactly one audit entry, and denied actions create zero
    ✓ Requirements 1 & 2: Audit logs are append-only; neither users nor admins can clear, hide, modify, or delete entries via direct APIs or PostgreSQL SQL
    ✓ Requirement 5: Owner and authorized Admin can view appropriate audit logs; unauthorized users are blocked
    ✓ Requirement 4: Hash-chain verification passes on the live ledger and detects payload tampering, link tampering, deletion, and reordering
PASS tests/g4OwnerOnlyAuthorization.test.ts
PASS tests/g1UnauthorizedAccess.test.ts

Test Suites: 9 passed, 9 total
Tests:       71 passed, 71 total
Snapshots:   0 total
Time:        45.355 s
```
