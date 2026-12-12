# TrustVault — Secure Document Sharing System

## Live Demo

[Open TrustVault](https://trustvault-xqr2.onrender.com)

TrustVault is a full-stack secure document sharing platform built with **server-side authorization**, **immediate access revocation**, **private object storage**, **PostgreSQL relational persistence**, and **tamper-evident SHA-256 hash-chained audit logging**.

## Core Security Guarantees (G1–G5)

- **G1 — Server-Side Authorization**: Every document endpoint validates the authenticated user and queries live PostgreSQL ownership or active permissions via centralized middleware (`src/server/middleware/documentAuth.ts`). UUIDs are never treated as bearer authorization.
- **G2 — Immediate Access Revocation**: Revoking access updates `permissions.revoked_at` atomically in PostgreSQL. Because documents are never exposed via public URLs or long-lived signed links and every request verifies live database permissions with `Cache-Control: no-store`, revocation takes effect immediately.
- **G3 — Permission Enforcement**: `VIEW` permission allows viewing metadata and inline streaming (`/api/documents/:id/view`) only; download requests (`/api/documents/:id/download`) strictly return `HTTP 403`. `DOWNLOAD` allows both viewing and downloading. Recipients cannot escalate their own permissions.
- **G4 — Owner-Only Operations**: Sharing, changing permissions, revoking access, deleting a document, and inspecting a document's audit history are restricted strictly to the document owner or an explicitly authorized administrator.
- **G5 — Tamper-Evident Audit Logs**: Every successful `LOGIN`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, and `DELETE` operation atomically writes exactly one SHA-256 hash-chained record into `audit_logs` using a transaction-scoped PostgreSQL advisory lock (`pg_advisory_xact_lock`). Audit entries are permanently preserved and visible to authorized reviewers (document owners and administrators)—no user or administrator can clear, hide, edit, or delete audit logs through the UI or API. Database triggers (`BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE`) block modifications at the PostgreSQL engine level, and failed authorization attempts are never logged as successful actions.

## Technology Stack

- **Frontend**: React 19, Vite, TypeScript, Tailwind CSS, React Router, Axios, Lucide Icons
- **Backend**: Node.js, Express.js, Helmet, Multer, Zod, Cookie-Parser
- **Database & ORM**: PostgreSQL (Cloud SQL) with **Drizzle ORM** (`drizzle-orm`, `drizzle-kit`, `pg` connection pooling)
- **Authentication**: `bcryptjs` (12 salt rounds), PostgreSQL server-side expiring sessions (SHA-256 token digests), `HttpOnly` secure cookies, CSRF protection, plus Firebase Google Sign-In
- **Private Storage**: Private S3-compatible object storage (`@aws-sdk/client-s3` for AWS S3, Cloudflare R2, MinIO) when S3 credentials are supplied, automatically backed by durable **Private PostgreSQL Binary Storage** (`document_blobs` `bytea` table with optional AES-256-GCM application-layer encryption via `VAULT_ENCRYPTION_KEY`) when S3 credentials are not yet configured. Zero public URLs, zero mock storage, and full durability across restarts.
- **Testing**: Jest + Supertest automated integration and security suite

## Project Structure

```text
.
├── server.ts                         # Full-stack Express + Vite entry point (port 3000)
├── src/
│   ├── db/
│   │   ├── schema.ts                 # PostgreSQL schema (users, sessions, documents, document_blobs, permissions, audit_logs)
│   │   ├── index.ts                  # pg.Pool (Object Method) + Drizzle client
│   │   ├── drizzle.config.ts         # Drizzle Kit admin migration config
│   │   └── apply-triggers.ts         # Installs PostgreSQL G5 immutability triggers
│   ├── server/
│   │   ├── app.ts                    # Express app factory (security headers, CSRF, routes)
│   │   ├── controllers/              # auth, document, audit, admin controllers
│   │   ├── middleware/               # auth.ts (session/JWT/admin), documentAuth.ts (G1–G4)
│   │   ├── routes/                   # REST route definitions
│   │   ├── services/                 # storageService.ts (S3 / Private PostgreSQL Vault), auditService.ts (G5)
│   │   └── utils/                    # crypto.ts (bcrypt/SHA-256), fileValidation.ts
│   ├── context/AuthContext.tsx       # Frontend session state
│   ├── services/api.ts               # Axios client (withCredentials + X-Requested-With)
│   ├── components/                   # Layout, ProtectedRoute, Alert
│   └── pages/                        # Application pages (Login, Signup, Dashboard, My Documents, Upload,
│                                     # Shared With Me, Share, Document Details, Audit Logs, Profile, Admin)
├── drizzle/
│   └── 0001_audit_immutability_trigger.sql
├── tests/                            # Automated Jest + Supertest suites (G1–G5, hardening, password recovery, audit immutability)
├── README.md
├── THREATS.md
└── PROMPTS.md
```

## Installation & Setup

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and populate the required values. Never commit `.env` or real secrets.

- **Mandatory Database Variables** (automatically injected by AI Studio Cloud SQL; required when deploying externally to Render, Railway, or self-hosted servers):
  - `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD` (application runtime pool)
  - `SQL_ADMIN_USER`, `SQL_ADMIN_PASSWORD` (schema push and G5 trigger setup)
- **Recommended Security & Runtime Variables**:
  - `APP_URL` (public base URL of your deployment)
  - `SESSION_TTL_HOURS` (default `24`)
  - `ADMIN_SETUP_SECRET` (optional passphrase protecting `/admin` elevation; if omitted, a one-time first-run Admin Claim locks after the first admin is configured)
  - `VAULT_ENCRYPTION_KEY` (optional 64-char hex key enabling application-layer AES-256-GCM encryption for private PostgreSQL document blobs)
- **Optional Private S3-Compatible Storage** (AWS S3, Cloudflare R2, MinIO):
  - `S3_BUCKET`, `S3_REGION`, `S3_ENDPOINT` (optional for R2/MinIO), `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_FORCE_PATH_STYLE`
  - When omitted, TrustVault automatically persists binary files privately inside PostgreSQL `document_blobs` (`bytea`) atomically within the upload transaction — zero public URLs and fully persistent across restarts.

### 3. Push Schema & Apply G5 Database Triggers

```bash
npx drizzle-kit push --config=src/db/drizzle.config.ts
npx tsx src/db/apply-triggers.ts
```

### 4. Run Locally

```bash
npm run dev
```

The app and REST API are served on `http://localhost:3000`.

## API Documentation

### Authentication (`/api/auth`)
- `POST /api/auth/register` — Register user (`name`, `email`, `password`), hashes with bcrypt, opens PostgreSQL session, sets `HttpOnly` cookie, logs `LOGIN`.
- `POST /api/auth/login` — Verifies bcrypt password, opens PostgreSQL session, logs `LOGIN`.
- `POST /api/auth/google` — Verifies Firebase ID token, links/creates user, opens session, logs `LOGIN`.
- `POST /api/auth/logout` — Revokes server-side session and clears cookie.
- `GET /api/auth/me` — Returns current authenticated user profile.
- `GET /api/auth/sessions` — Lists current user's server-side sessions.
- `DELETE /api/auth/sessions/:sessionId` — Revokes one of the current user's sessions.
- `POST /api/auth/change-password` — Updates bcrypt password hash and revokes other sessions.

### Documents (`/api/documents`) — All routes require authentication
- `GET /api/documents/dashboard` — Returns uploaded count, shared counts, and scoped recent activity.
- `POST /api/documents` — Multipart file upload (`PDF`, `DOC`, `DOCX`, `TXT`, max 10 MB) with server-side extension, MIME, and magic-byte validation. Private by default. Logs `UPLOAD`.
- `GET /api/documents/mine` — Lists non-deleted documents owned by the caller.
- `GET /api/documents/shared` — Lists non-deleted documents with active (`revoked_at IS NULL`) permissions granted to the caller.
- `GET /api/documents/:id` *(G1/G2)* — Returns document metadata and (for owner/admin) recipient list.
- `GET /api/documents/:id/view` *(G1/G2/G3)* — Streams private file inline with `Cache-Control: no-store`. Logs `VIEW`.
- `GET /api/documents/:id/download` *(G1/G2/G3)* — Requires owner or `DOWNLOAD` permission (`403` for `VIEW`). Streams file as attachment. Logs `DOWNLOAD`.
- `POST /api/documents/:id/share` *(G4)* — Owner/Admin grants or updates `VIEW`/`DOWNLOAD` permission. Logs `SHARE`.
- `PATCH /api/documents/:id/permissions/:targetUserId` *(G4)* — Owner/Admin changes permission level. Logs `SHARE`.
- `POST /api/documents/:id/revoke` / `DELETE /api/documents/:id/permissions/:targetUserId` *(G2/G4)* — Immediately marks permission revoked. Logs `REVOKE`.
- `DELETE /api/documents/:id` *(G4)* — Soft-deletes metadata, revokes all shares, removes private storage binary, retains audit logs, and logs `DELETE`.
- `GET /api/documents/:id/audit` *(G4/G5)* — Owner/Admin views document audit trail.

### Audit Logs (`/api/audit`)
- `GET /api/audit` — Permanently returns audit entries scoped to the user's own activity & owned documents (or full system ledger for `ADMIN`) without watermark filtering or log hiding. No clear, edit, or delete audit endpoints exist for any role.
- `GET /api/audit/verify` — Recomputes SHA-256 hash chain across all entries ordered by `sequence_number` and reports cryptographic integrity.

### Administration (`/api/admin`)
- `GET /api/admin/bootstrap-status` — Checks whether initial admin claim is available.
- `POST /api/admin/bootstrap` — Atomic one-time first-admin claim (or `ADMIN_SETUP_SECRET` elevation).
- `GET /api/admin/overview` *(Admin)* — System counts, storage mode, and hash chain verification.
- `GET /api/admin/users` *(Admin)* — Lists users and document counts.
- `PATCH /api/admin/users/:userId/role` *(Admin)* — Promotes/demotes `USER`/`ADMIN` (guards against demoting the last admin).
- `GET /api/admin/documents` *(Admin)* — Registry of active and soft-deleted documents.

## Running Automated Security Tests

```bash
npm test
```

This executes the full Jest + Supertest suite across `tests/` against the live Express application and PostgreSQL database, validating Authentication, File Validation, Password Recovery, Shared Document Deletion, Production Hardening, and Guarantees **G1–G5** (including permanent audit log immutability and visibility).

## Deployment Guide

1. **Source Control**: Push the repository to GitHub (`.env` and `private_vault_storage/` are git-ignored).
2. **Managed PostgreSQL**: Provision PostgreSQL (Cloud SQL, Neon, Render Postgres, or Railway Postgres) and run:
   ```bash
   npx drizzle-kit push --config=src/db/drizzle.config.ts
   npx tsx src/db/apply-triggers.ts
   ```
3. **Private S3-Compatible Object Storage**: Create a **private** bucket (block all public access) in AWS S3, Cloudflare R2, or MinIO, and configure `S3_BUCKET`, `S3_REGION`, `S3_ENDPOINT`, `S3_ACCESS_KEY_ID`, and `S3_SECRET_ACCESS_KEY`.
4. **Application Hosting (Render / Railway / Cloud Run)**:
   - Build command: `npm install && npm run build`
   - Start command: `NODE_ENV=production npx tsx server.ts` (or compiled server)
   - Set `NODE_ENV=production`, `APP_URL`, `SQL_*`, `S3_*`, and `ADMIN_SETUP_SECRET` in the host's secret environment panel.
