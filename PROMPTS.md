# TrustVault — Engineering Log & AI Interactions (`PROMPTS.md`)

This file accurately documents the prompts, architectural decisions, bugs and security gaps discovered during development and testing, and verified corrections made while building TrustVault.

---

## 1. Prompt Timeline & Scope

1. **Initial Build**: Full-stack **TrustVault — Secure Document Sharing System** meeting guarantees **G1–G5** (React + Vite + Tailwind + Express + PostgreSQL + private document storage + bcrypt + HttpOnly server-side sessions + tamper-evident SHA-256 audit ledger + Jest/Supertest suite).
2. **Private Storage & Local Setup**: Replaced local ephemeral disk fallback with durable private PostgreSQL binary storage (`document_blobs` `bytea` table with optional AES-256-GCM encryption via `VAULT_ENCRYPTION_KEY`) when external `S3_*` credentials are not configured, and documented optional vs. required environment variables.
3. **Recipient Viewing & Chrome Blocking Fix**: Diagnosed Chrome blocking PDF previews inside embedded preview frames (`<iframe src="blob:...">` and `Cross-Origin-Resource-Policy: same-origin`). Built a canvas-based in-app PDF viewer (`PdfCanvasViewer.tsx` using `pdfjs-dist` with local Vite worker) plus safe `.docx`/`.txt`/`.doc` inline previews, disabled `crossOriginResourcePolicy` in Helmet, and added live revocation checks while a document is open.
4. **Ownership & Complete Workflow Verification**: Verified single-source ownership (no duplicate document copies on share, owner retains visibility before/after share and after revoke) and added end-to-end 10-scenario workflow tests (`tests/workflow.test.ts`), `Referer` CSRF fallback, and admin-only restriction on `/api/auth/users/lookup`.
5. **Production Security Hardening**: Added server-side IP-based and account-based rate limiting (`HTTP 429`) for login, registration, and admin bootstrap; locked initial admin setup behind a mandatory strong `ADMIN_SETUP_SECRET` (16+ chars, timing-safe SHA-256 comparison, strictly one-time only); added strict OLE2 binary header validation for legacy `.doc` uploads; and verified all 37 automated tests, TypeScript lint, and production build.

---

## 2. Key Architectural Decisions & Platform Adjustments

1. **Drizzle ORM on Cloud SQL PostgreSQL**:
   - The initial brief listed Prisma ORM; in the AI Studio Cloud SQL environment, Cloud SQL provisioning and schema push standardize on **Drizzle ORM** with PostgreSQL (`pg` Pool Object Method). All six relational tables (`users`, `sessions`, `documents`, `document_blobs`, `permissions`, `audit_logs`), foreign keys (`ON DELETE RESTRICT` on audit history), unique indexes, and PostgreSQL immutability triggers were implemented directly in PostgreSQL.
2. **Dual Storage Backends Without Public URLs**:
   - Supports private S3-compatible buckets (`@aws-sdk/client-s3`) when `S3_*` env vars are configured, and durable private PostgreSQL binary storage (`document_blobs` with optional AES-256-GCM via `VAULT_ENCRYPTION_KEY`) otherwise. Zero public URLs or presigned bypass links are ever generated.
3. **In-App Secure Document Viewer (`<canvas>` + Safe Text)**:
   - Streams authenticated bytes via `GET /api/documents/:id/view` (`ArrayBuffer`, `Cache-Control: no-store`, `Accept-Ranges: none`) and renders PDFs onto `<canvas>` using `pdfjs-dist` so Chrome never blocks nested frames and native browser PDF download controls are not exposed to `VIEW`-only recipients.

---

## 3. Issues Encountered & Verified Corrections

1. **Deterministic Hash Verification Across PostgreSQL `jsonb` & Timestamps**:
   - *Fix*: Added recursive `canonicalJson()` key sorting in `src/server/utils/crypto.ts` and persisted canonical ISO-8601 `timestamp_iso` strings alongside `created_at`.
2. **Concurrent Hash-Chain Fork Prevention**:
   - *Fix*: Serialized `appendAuditLog()` with `SELECT pg_advisory_xact_lock(74829103)` inside `db.transaction`.
3. **Jest ESM Interop with `firebase-admin` / `jose` & JSON Imports**:
   - *Fix*: Configured `jest.config.cjs` + `jest-esbuild-transformer.cjs` to transform `^.+\\.(ts|tsx|js|mjs)$` to CJS (excluding `.json`) with `transformIgnorePatterns: ['/node_modules/(?!(jose)/)']`.
4. **Chrome Blocking Embedded Document Previews**:
   - *Issue*: Native `<iframe src="blob:...">` PDF previews and Helmet's default `Cross-Origin-Resource-Policy: same-origin` header caused Chrome to block previews inside embedded frames.
   - *Fix*: Replaced iframe PDF preview with canvas-based `PdfCanvasViewer.tsx`, disabled `crossOriginResourcePolicy` in Helmet, added live server re-checks (`GET /api/documents/:id`) to purge in-memory content immediately on revocation, and rejected `HEAD` requests on `/view` & `/download` (`405`) so audit counts stay strictly `1:1`.
5. **Removed Removed Option in `pdfjs-dist` v6**:
   - *Issue*: Passing `isEvalSupported: false` failed `tsc --noEmit` (`TS2353`) because `pdfjs-dist` v6 removed `eval()` support and dropped that parameter.
   - *Fix*: Removed `isEvalSupported` and verified `tsc --noEmit` passes with zero errors.
6. **Production Hardening Gaps Identified & Closed**:
   - *User Enumeration*: Restricted unused `GET /api/auth/users/lookup` to `requireAdmin`.
   - *Rate Limiting*: Built `src/server/middleware/rateLimit.ts` enforcing IP-based and account-based limits with HTTP `429` + `Retry-After` on `/api/auth/login`, `/api/auth/register`, and `/api/admin/bootstrap`.
   - *Initial Admin Bootstrap*: Removed secret-less first-user claim; enforced a minimum 16-character `ADMIN_SETUP_SECRET` verified via SHA-256 + `crypto.timingSafeEqual`, permanently locking bootstrap after the first admin exists (even if the valid secret is replayed).
   - *Legacy `.doc` Validation*: Added strict OLE2 Compound File Binary Format header validation (`>= 512` bytes, `D0 CF 11 E0 A1 B1 1A E1`, major version `3`/`4`, byte order `FE FF`) plus Mach-O and `#!` rejection.

---

## 4. AI Suggestions, Limitations & Human Corrections

During development, AI-assisted suggestions were reviewed and tested instead of being accepted without verification. Some initial approaches required correction after practical testing.

1. **PDF Preview Approach**
   - *Initial approach:* An embedded iframe using a blob URL was used for PDF previews.
   - *Problem identified:* Chrome blocked the preview because of browser security restrictions and response headers.
   - *Correction:* Replaced the iframe approach with an authenticated, canvas-based PDF viewer using `pdfjs-dist`. The solution was verified through document-viewing and access-revocation tests.

2. **ORM and Database Setup**
   - *Initial assumption:* Prisma ORM was considered in the initial project brief.
   - *Problem identified:* The available Cloud SQL environment used a Drizzle-based setup.
   - *Correction:* Adapted the database implementation to Drizzle ORM and verified the schema, relationships, migrations, and PostgreSQL constraints.

3. **PDF.js Version Compatibility**
   - *Initial approach:* The `isEvalSupported` option was included in the PDF.js configuration.
   - *Problem identified:* TypeScript compilation reported an error because this option was removed in the installed `pdfjs-dist` v6 version.
   - *Correction:* Removed the unsupported option and verified the project using `tsc --noEmit`.

4. **Document Access and Revocation**
   - *Initial verification gap:* A previously opened document could remain visible in an already-open browser viewer after access was revoked.
   - *Correction:* Added server-side access rechecks and immediate viewer-content cleanup on revocation. Verified that subsequent requests using previously known document IDs and URLs were denied.

**Human Verification:** AI-assisted development was treated as a support process, not as proof of correctness. Implementation decisions were checked against actual browser behaviour, TypeScript compilation, database constraints, and automated security tests. Final corrections were retained only after verification.

---

### 5. Verification Summary

The latest automated test run was executed using:

`npm test -- --verbose`

**Results:**
- Test Suites: 9 passed, 9 total
- Tests: 71 passed, 71 total
- Failed Tests: 0
- Snapshots: 0
- Execution Time: 27.635 seconds

All automated test suites passed successfully, covering authentication, authorization, document sharing, permission enforcement, access revocation, password recovery, and audit-log integrity.
