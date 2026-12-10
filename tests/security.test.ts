import 'dotenv/config';
import crypto from 'crypto';
import request from 'supertest';
import { asc, eq, gte } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import { auditLogs, documentBlobs, documents } from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import {
  verifyAuditChainEntries,
  verifyFullAuditChain,
} from '../src/server/services/auditService.ts';

const app = createApp();

describe('TrustVault Security & Integration Suite (G1–G5)', () => {
  const suffix = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const password = 'VaultPassword123';

  const userA = {
    name: 'Alice Owner',
    email: `alice.${suffix}@trustvault.test`,
    password,
    id: '',
  };
  const userB = {
    name: 'Bob Recipient',
    email: `bob.${suffix}@trustvault.test`,
    password,
    id: '',
  };
  const userC = {
    name: 'Charlie Outsider',
    email: `charlie.${suffix}@trustvault.test`,
    password,
    id: '',
  };

  const agentA = request.agent(app);
  const agentB = request.agent(app);
  const agentC = request.agent(app);

  let docAId = '';
  let docAContent = `Confidential TrustVault Architecture Document [${suffix}]`;
  let initialMaxSeq = 0;

  async function countAuditEntriesSince(
    minSeq: number,
    filter: { action: string; documentId?: string; actorUserId?: string }
  ): Promise<number> {
    const rows = await db
      .select()
      .from(auditLogs)
      .where(gte(auditLogs.sequenceNumber, minSeq));

    return rows.filter((r) => {
      if (r.action !== filter.action) return false;
      if (filter.documentId && r.documentId !== filter.documentId) return false;
      if (filter.actorUserId && r.actorUserId !== filter.actorUserId) return false;
      return true;
    }).length;
  }

  beforeAll(async () => {
    const existing = await db
      .select({ seq: auditLogs.sequenceNumber })
      .from(auditLogs)
      .orderBy(asc(auditLogs.sequenceNumber));
    initialMaxSeq = existing.length > 0 ? existing[existing.length - 1].seq : 0;

    // Register User A, User B, User C
    const resA = await agentA
      .post('/api/auth/register')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: userA.name, email: userA.email, password: userA.password });
    expect(resA.status).toBe(201);
    userA.id = resA.body.user.id;

    const resB = await agentB
      .post('/api/auth/register')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: userB.name, email: userB.email, password: userB.password });
    expect(resB.status).toBe(201);
    userB.id = resB.body.user.id;

    const resC = await agentC
      .post('/api/auth/register')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: userC.name, email: userC.email, password: userC.password });
    expect(resC.status).toBe(201);
    userC.id = resC.body.user.id;
  });

  afterAll(async () => {
    await pool.end();
  });

  // =========================================================================
  // AUTHENTICATION & INPUT VALIDATION
  // =========================================================================
  describe('Authentication & File Validation', () => {
    test('Rejects unauthenticated access to protected endpoints with 401', async () => {
      const res1 = await request(app).get('/api/documents/mine');
      const res2 = await request(app).get('/api/audit');
      const res3 = await request(app).get('/api/admin/overview');
      expect(res1.status).toBe(401);
      expect(res2.status).toBe(401);
      expect(res3.status).toBe(401);
    });

    test('Prevents duplicate email registration with 409 Conflict', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: 'Duplicate Alice', email: userA.email, password });
      expect(res.status).toBe(409);
    });

    test('Validates login credentials and creates exactly 1 LOGIN audit entry only on success', async () => {
      const beforeFail = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'LOGIN',
        actorUserId: userA.id,
      });

      const badLogin = await request(app)
        .post('/api/auth/login')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userA.email, password: 'WrongPassword999' });
      expect(badLogin.status).toBe(401);

      const afterFail = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'LOGIN',
        actorUserId: userA.id,
      });
      expect(afterFail).toBe(beforeFail);

      const goodLogin = await agentA
        .post('/api/auth/login')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userA.email, password: userA.password });
      expect(goodLogin.status).toBe(200);
      expect(goodLogin.headers['set-cookie']).toBeDefined();
      expect(goodLogin.headers['set-cookie'][0]).toMatch(/HttpOnly/i);

      const afterSuccess = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'LOGIN',
        actorUserId: userA.id,
      });
      expect(afterSuccess).toBe(beforeFail + 1);
    });

    test('Rejects unsupported or spoofed executable uploads on the server', async () => {
      const badExt = await agentA
        .post('/api/documents')
        .set('X-Requested-With', 'TrustVault')
        .field('title', 'Malicious Script')
        .attach('file', Buffer.from('<script>alert(1)</script>'), {
          filename: 'payload.html',
          contentType: 'text/html',
        });
      expect(badExt.status).toBe(400);

      const badPdfSignature = await agentA
        .post('/api/documents')
        .set('X-Requested-With', 'TrustVault')
        .field('title', 'Fake PDF')
        .attach('file', Buffer.from('MZfake-exe-content'), {
          filename: 'spoofed.pdf',
          contentType: 'application/pdf',
        });
      expect(badPdfSignature.status).toBe(400);
    });
  });

  // =========================================================================
  // G1: SERVER-SIDE AUTHORIZATION
  // =========================================================================
  describe('G1 — Server-Side Authorization (IDOR & Direct API Protection)', () => {
    test('User A uploads a private document and generates exactly 1 UPLOAD audit entry', async () => {
      const uploadRes = await agentA
        .post('/api/documents')
        .set('X-Requested-With', 'TrustVault')
        .field('title', 'Secret Strategy Spec')
        .field('description', 'Private architecture notes')
        .attach('file', Buffer.from(docAContent, 'utf8'), {
          filename: 'strategy.txt',
          contentType: 'text/plain',
        });

      expect(uploadRes.status).toBe(201);
      expect(uploadRes.body.document.id).toBeDefined();
      expect(uploadRes.body.document.storageKey).toBeUndefined();
      expect(uploadRes.body.document.storageProvider).toBe('postgres');
      docAId = uploadRes.body.document.id;

      const [storedBlob] = await db
        .select()
        .from(documentBlobs)
        .where(eq(documentBlobs.documentId, docAId))
        .limit(1);
      expect(storedBlob).toBeDefined();
      expect(Buffer.from(storedBlob.content).toString('utf8')).toBe(docAContent);

      const uploadAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'UPLOAD',
        documentId: docAId,
        actorUserId: userA.id,
      });
      expect(uploadAudits).toBe(1);
    });

    test('User B cannot access User A private document via metadata, view, or download APIs', async () => {
      const metaRes = await agentB.get(`/api/documents/${docAId}`);
      expect(metaRes.status).toBe(403);

      const viewRes = await agentB.get(`/api/documents/${docAId}/view`);
      expect(viewRes.status).toBe(403);

      const downloadRes = await agentB.get(`/api/documents/${docAId}/download`);
      expect(downloadRes.status).toBe(403);
    });

    test('Guessed or manipulated document IDs cannot bypass authorization', async () => {
      const randomUuid = crypto.randomUUID();
      const nonExistentRes = await agentB.get(`/api/documents/${randomUuid}/view`);
      expect(nonExistentRes.status).toBe(404);

      const malformedRes = await agentB.get('/api/documents/not-a-valid-uuid/download');
      expect(malformedRes.status).toBe(404);
    });

    test('Failed authorization attempts do NOT create VIEW or DOWNLOAD audit entries', async () => {
      const viewAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'VIEW',
        documentId: docAId,
        actorUserId: userB.id,
      });
      const downloadAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'DOWNLOAD',
        documentId: docAId,
        actorUserId: userB.id,
      });
      expect(viewAudits).toBe(0);
      expect(downloadAudits).toBe(0);
    });
  });

  // =========================================================================
  // G3: PERMISSION ENFORCEMENT
  // =========================================================================
  describe('G3 — Strict Permission Enforcement (VIEW vs DOWNLOAD)', () => {
    test('User B with VIEW permission can view inline but is strictly blocked from downloading', async () => {
      const shareRes = await agentA
        .post(`/api/documents/${docAId}/share`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userB.email, permission: 'VIEW' });
      expect(shareRes.status).toBe(200);

      const shareAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'SHARE',
        documentId: docAId,
        actorUserId: userA.id,
      });
      expect(shareAudits).toBe(1);

      const viewRes = await agentB.get(`/api/documents/${docAId}/view`);
      expect(viewRes.status).toBe(200);
      expect(viewRes.text).toBe(docAContent);
      expect(viewRes.headers['cache-control']).toMatch(/no-store/i);

      const viewAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'VIEW',
        documentId: docAId,
        actorUserId: userB.id,
      });
      expect(viewAudits).toBe(1);

      // VIEW must NEVER allow downloading
      const downloadRes = await agentB.get(`/api/documents/${docAId}/download`);
      expect(downloadRes.status).toBe(403);

      const failedDownloadAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'DOWNLOAD',
        documentId: docAId,
        actorUserId: userB.id,
      });
      expect(failedDownloadAudits).toBe(0);
    });

    test('User B cannot escalate their own permission from VIEW to DOWNLOAD', async () => {
      const selfShareRes = await agentB
        .post(`/api/documents/${docAId}/share`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userB.email, permission: 'DOWNLOAD' });
      expect(selfShareRes.status).toBe(403);

      const selfPatchRes = await agentB
        .patch(`/api/documents/${docAId}/permissions/${userB.id}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ permission: 'DOWNLOAD' });
      expect(selfPatchRes.status).toBe(403);
    });

    test('Owner upgrades User B to DOWNLOAD; User B can now download and generates 1 DOWNLOAD audit entry', async () => {
      const upgradeRes = await agentA
        .patch(`/api/documents/${docAId}/permissions/${userB.id}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ permission: 'DOWNLOAD' });
      expect(upgradeRes.status).toBe(200);

      const downloadRes = await agentB.get(`/api/documents/${docAId}/download`);
      expect(downloadRes.status).toBe(200);
      expect(downloadRes.text).toBe(docAContent);
      expect(downloadRes.headers['content-disposition']).toMatch(/attachment/i);

      const downloadAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'DOWNLOAD',
        documentId: docAId,
        actorUserId: userB.id,
      });
      expect(downloadAudits).toBe(1);
    });
  });

  // =========================================================================
  // G4: OWNER-ONLY OPERATIONS
  // =========================================================================
  describe('G4 — Owner-Only Operations', () => {
    test('Non-owner User B (even with DOWNLOAD access) cannot share, revoke, read audit history, or delete User A document', async () => {
      const shareAttempt = await agentB
        .post(`/api/documents/${docAId}/share`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userC.email, permission: 'VIEW' });
      expect(shareAttempt.status).toBe(403);

      const revokeAttempt = await agentB
        .post(`/api/documents/${docAId}/revoke`)
        .set('X-Requested-With', 'TrustVault')
        .send({ targetUserId: userB.id });
      expect(revokeAttempt.status).toBe(403);

      const auditAttempt = await agentB.get(`/api/documents/${docAId}/audit`);
      expect(auditAttempt.status).toBe(403);

      const scopedAuditAttempt = await agentB.get(
        `/api/audit?documentId=${docAId}`
      );
      expect(scopedAuditAttempt.status).toBe(403);

      const deleteAttempt = await agentB
        .delete(`/api/documents/${docAId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(deleteAttempt.status).toBe(403);
    });
  });

  // =========================================================================
  // G2: IMMEDIATE ACCESS REVOCATION
  // =========================================================================
  describe('G2 — Immediate Access Revocation', () => {
    test('Revoking User B access denies subsequent requests immediately using previously known IDs & URLs', async () => {
      const revokeRes = await agentA
        .post(`/api/documents/${docAId}/revoke`)
        .set('X-Requested-With', 'TrustVault')
        .send({ targetUserId: userB.id });
      expect(revokeRes.status).toBe(200);

      const revokeAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'REVOKE',
        documentId: docAId,
        actorUserId: userA.id,
      });
      expect(revokeAudits).toBe(1);

      // Immediately attempt previously working endpoints
      const metaAfter = await agentB.get(`/api/documents/${docAId}`);
      const viewAfter = await agentB.get(`/api/documents/${docAId}/view`);
      const downloadAfter = await agentB.get(`/api/documents/${docAId}/download`);

      expect(metaAfter.status).toBe(403);
      expect(viewAfter.status).toBe(403);
      expect(downloadAfter.status).toBe(403);

      const sharedList = await agentB.get('/api/documents/shared');
      expect(sharedList.status).toBe(200);
      const stillListed = sharedList.body.documents.some(
        (d: { id: string }) => d.id === docAId
      );
      expect(stillListed).toBe(false);
    });
  });

  // =========================================================================
  // G5: TAMPER-EVIDENT AUDIT LOGS & DOCUMENT DELETION RETENTION
  // =========================================================================
  describe('G5 — Tamper-Evident Append-Only Audit Logs', () => {
    test('Owner deletes document, generates 1 DELETE audit entry, and retains full audit history', async () => {
      const delRes = await agentA
        .delete(`/api/documents/${docAId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(delRes.status).toBe(200);

      // Document is no longer accessible after deletion and private binary blob is wiped
      const afterDel = await agentA.get(`/api/documents/${docAId}`);
      expect(afterDel.status).toBe(404);

      const remainingBlobs = await db
        .select()
        .from(documentBlobs)
        .where(eq(documentBlobs.documentId, docAId));
      expect(remainingBlobs.length).toBe(0);

      // Audit log entries for the deleted document are strictly retained
      const deleteAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'DELETE',
        documentId: docAId,
        actorUserId: userA.id,
      });
      expect(deleteAudits).toBe(1);

      const allDocAudits = await db
        .select()
        .from(auditLogs)
        .where(eq(auditLogs.documentId, docAId));
      // UPLOAD + SHARE (VIEW) + VIEW + SHARE (DOWNLOAD) + DOWNLOAD + REVOKE + DELETE = 7
      expect(allDocAudits.length).toBe(7);
    });

    test('PostgreSQL trigger strictly blocks UPDATE on existing audit_logs rows', async () => {
      const [sample] = await db
        .select()
        .from(auditLogs)
        .where(eq(auditLogs.documentId, docAId))
        .limit(1);
      expect(sample).toBeDefined();

      await expect(
        pool.query(`UPDATE audit_logs SET action = 'TAMPERED' WHERE id = $1`, [
          sample.id,
        ])
      ).rejects.toThrow(/append-only|prohibited/i);
    });

    test('PostgreSQL trigger strictly blocks DELETE on existing audit_logs rows', async () => {
      const [sample] = await db
        .select()
        .from(auditLogs)
        .where(eq(auditLogs.documentId, docAId))
        .limit(1);
      expect(sample).toBeDefined();

      await expect(
        pool.query(`DELETE FROM audit_logs WHERE id = $1`, [sample.id])
      ).rejects.toThrow(/append-only|prohibited/i);
    });

    test('SHA-256 hash chain verifies cleanly on real database ledger and detects payload or link tampering', async () => {
      // 1. Live API verification
      const apiVerify = await agentA.get('/api/audit/verify');
      expect(apiVerify.status).toBe(200);
      expect(apiVerify.body.verification.valid).toBe(true);
      expect(apiVerify.body.verification.totalChecked).toBeGreaterThanOrEqual(10);

      // 2. Direct service verification
      const directVerify = await verifyFullAuditChain();
      expect(directVerify.valid).toBe(true);

      // 3. Simulate tampering on a copy of the database ledger and confirm detection
      const snapshot = await db
        .select()
        .from(auditLogs)
        .orderBy(asc(auditLogs.sequenceNumber));

      const tamperedPayload = snapshot.map((row, idx) =>
        idx === snapshot.length - 2 ? { ...row, action: 'TAMPERED_ACTION' } : row
      );
      const payloadResult = verifyAuditChainEntries(tamperedPayload);
      expect(payloadResult.valid).toBe(false);
      expect(payloadResult.brokenAtIndex).toBe(snapshot.length - 2);
      expect(payloadResult.brokenEntryId).toBe(snapshot[snapshot.length - 2].id);

      const tamperedLink = snapshot.map((row, idx) =>
        idx === snapshot.length - 1
          ? { ...row, previousHash: 'f'.repeat(64) }
          : row
      );
      const linkResult = verifyAuditChainEntries(tamperedLink);
      expect(linkResult.valid).toBe(false);
      expect(linkResult.brokenAtIndex).toBe(snapshot.length - 1);
    });
  });

  // =========================================================================
  // RECIPIENT SHARED PDF INLINE VIEWING (VIEW ALLOWED, DOWNLOAD BLOCKED)
  // =========================================================================
  describe('Recipient Shared PDF Inline Viewing (VIEW-only Flow)', () => {
    const samplePdfBytes = Buffer.from(
      `%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n`,
      'utf8'
    );

    test('Recipient sees shared PDF in Shared With Me, streams inline via /view, and is blocked on /download', async () => {
      // 1. User A uploads a private PDF
      const uploadRes = await agentA
        .post('/api/documents')
        .set('X-Requested-With', 'TrustVault')
        .field('title', 'Shared Traffic Report')
        .attach('file', samplePdfBytes, {
          filename: 'traffic-report.pdf',
          contentType: 'application/pdf',
        });
      expect(uploadRes.status).toBe(201);
      const pdfId: string = uploadRes.body.document.id;

      // 2. User A shares PDF with User B with VIEW permission
      const shareRes = await agentA
        .post(`/api/documents/${pdfId}/share`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userB.email, permission: 'VIEW' });
      expect(shareRes.status).toBe(200);

      // 3. Recipient sees the PDF in Shared With Me with permission = VIEW
      const sharedList = await agentB.get('/api/documents/shared');
      expect(sharedList.status).toBe(200);
      const sharedEntry = sharedList.body.documents.find(
        (d: { id: string }) => d.id === pdfId
      );
      expect(sharedEntry).toBeDefined();
      expect(sharedEntry.permission).toBe('VIEW');
      expect(sharedEntry.storageKey).toBeUndefined();

      // 4. Recipient opens document details page metadata
      const detailsRes = await agentB.get(`/api/documents/${pdfId}`);
      expect(detailsRes.status).toBe(200);
      expect(detailsRes.body.document.effectivePermission).toBe('VIEW');
      expect(detailsRes.body.document.canDownload).toBe(false);
      expect(detailsRes.body.document.canManage).toBe(false);
      expect(detailsRes.body.permissions).toEqual([]);

      // 5. Recipient streams the PDF inline via authenticated /view endpoint
      const viewRes = await agentB
        .get(`/api/documents/${pdfId}/view`)
        .buffer(true)
        .parse((res, cb) => {
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => cb(null, Buffer.concat(chunks)));
        });
      expect(viewRes.status).toBe(200);
      expect(viewRes.headers['content-type']).toMatch(/application\/pdf/i);
      expect(viewRes.headers['content-disposition']).toMatch(/^inline;/i);
      expect(viewRes.headers['cache-control']).toMatch(/no-store/i);
      expect(Buffer.compare(viewRes.body as Buffer, samplePdfBytes)).toBe(0);

      // Exactly 1 VIEW audit entry recorded for User B
      const viewAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'VIEW',
        documentId: pdfId,
        actorUserId: userB.id,
      });
      expect(viewAudits).toBe(1);

      // 6. Recipient attempting direct /download is strictly rejected with 403
      const downloadRes = await agentB.get(`/api/documents/${pdfId}/download`);
      expect(downloadRes.status).toBe(403);

      const downloadAudits = await countAuditEntriesSince(initialMaxSeq + 1, {
        action: 'DOWNLOAD',
        documentId: pdfId,
        actorUserId: userB.id,
      });
      expect(downloadAudits).toBe(0);

      // 7. Revoking access immediately blocks inline /view too
      const revokeRes = await agentA
        .post(`/api/documents/${pdfId}/revoke`)
        .set('X-Requested-With', 'TrustVault')
        .send({ targetUserId: userB.id });
      expect(revokeRes.status).toBe(200);

      const viewAfterRevoke = await agentB.get(`/api/documents/${pdfId}/view`);
      expect(viewAfterRevoke.status).toBe(403);

      // Cleanup test PDF
      const delRes = await agentA
        .delete(`/api/documents/${pdfId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(delRes.status).toBe(200);
    });

    test('Enforces Chrome-safe headers, prevents HEAD/metadata audit inflation, and blocks previously opened viewers immediately upon revocation', async () => {
      // 1. Owner uploads a PDF and shares VIEW access with User B
      const uploadRes = await agentA
        .post('/api/documents')
        .set('X-Requested-With', 'TrustVault')
        .field('title', `Viewer Hardening ${suffix}`)
        .attach('file', samplePdfBytes, {
          filename: 'viewer-hardening.pdf',
          contentType: 'application/pdf',
        });
      expect(uploadRes.status).toBe(201);
      const pdfId: string = uploadRes.body.document.id;

      const shareRes = await agentA
        .post(`/api/documents/${pdfId}/share`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userB.email, permission: 'VIEW' });
      expect(shareRes.status).toBe(200);

      // 2. HEAD requests must not trigger VIEW or DOWNLOAD audit entries
      const headViewRes = await agentB.head(`/api/documents/${pdfId}/view`);
      expect(headViewRes.status).toBe(405);
      const headDownloadRes = await agentA.head(`/api/documents/${pdfId}/download`);
      expect(headDownloadRes.status).toBe(405);

      expect(
        await countAuditEntriesSince(initialMaxSeq + 1, {
          action: 'VIEW',
          documentId: pdfId,
          actorUserId: userB.id,
        })
      ).toBe(0);
      expect(
        await countAuditEntriesSince(initialMaxSeq + 1, {
          action: 'DOWNLOAD',
          documentId: pdfId,
          actorUserId: userA.id,
        })
      ).toBe(0);

      // 3. Recipient views the PDF: verify Chrome-compatible headers & Accept-Ranges: none
      const viewRes = await agentB
        .get(`/api/documents/${pdfId}/view`)
        .buffer(true)
        .parse((res, cb) => {
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => cb(null, Buffer.concat(chunks)));
        });
      expect(viewRes.status).toBe(200);
      expect(viewRes.headers['x-frame-options']).toBeUndefined();
      expect(viewRes.headers['cross-origin-resource-policy']).toBeUndefined();
      expect(viewRes.headers['accept-ranges']).toBe('none');
      expect(viewRes.headers['cache-control']).toMatch(/no-store/i);
      expect(viewRes.headers['content-disposition']).toMatch(/^inline;/i);
      expect(Buffer.compare(viewRes.body as Buffer, samplePdfBytes)).toBe(0);

      // 4. Live viewer access re-check (GET /:id) succeeds before revocation and adds 0 extra VIEW logs
      const liveCheckBefore = await agentB.get(`/api/documents/${pdfId}`);
      expect(liveCheckBefore.status).toBe(200);
      expect(liveCheckBefore.body.document.canDownload).toBe(false);

      expect(
        await countAuditEntriesSince(initialMaxSeq + 1, {
          action: 'VIEW',
          documentId: pdfId,
          actorUserId: userB.id,
        })
      ).toBe(1);

      // 5. Owner revokes User B: live access re-check & subsequent /view & /download fail immediately with 403
      const revokeRes = await agentA
        .post(`/api/documents/${pdfId}/revoke`)
        .set('X-Requested-With', 'TrustVault')
        .send({ targetUserId: userB.id });
      expect(revokeRes.status).toBe(200);

      expect((await agentB.get(`/api/documents/${pdfId}`)).status).toBe(403);
      expect((await agentB.get(`/api/documents/${pdfId}/view`)).status).toBe(403);
      expect((await agentB.get(`/api/documents/${pdfId}/download`)).status).toBe(403);

      // Still exactly 1 VIEW audit for User B (failed post-revocation attempts log 0)
      expect(
        await countAuditEntriesSince(initialMaxSeq + 1, {
          action: 'VIEW',
          documentId: pdfId,
          actorUserId: userB.id,
        })
      ).toBe(1);

      // 6. Owner retains uninterrupted view & download access, each recording exactly 1 audit entry
      const ownerView = await agentA.get(`/api/documents/${pdfId}/view`);
      expect(ownerView.status).toBe(200);
      const ownerDownload = await agentA.get(`/api/documents/${pdfId}/download`);
      expect(ownerDownload.status).toBe(200);

      expect(
        await countAuditEntriesSince(initialMaxSeq + 1, {
          action: 'VIEW',
          documentId: pdfId,
          actorUserId: userA.id,
        })
      ).toBe(1);
      expect(
        await countAuditEntriesSince(initialMaxSeq + 1, {
          action: 'DOWNLOAD',
          documentId: pdfId,
          actorUserId: userA.id,
        })
      ).toBe(1);

      // Cleanup test PDF
      const delRes = await agentA
        .delete(`/api/documents/${pdfId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(delRes.status).toBe(200);
    });
  });

  // =========================================================================
  // OWNERSHIP & SHARING LIFECYCLE (OWNER VISIBILITY, SINGLE SOURCE, REVOCATION)
  // =========================================================================
  describe('Ownership & Sharing Lifecycle (Single-Source Document Guarantees)', () => {
    const lifecycleContent = `Shared Original Document Body [${suffix}]`;

    test('Preserves owner visibility, shares without duplicating files, enforces VIEW/DOWNLOAD, and leaves owner unaffected on revoke', async () => {
      // 1. Owner uploads a document and sees it in My Documents
      const uploadRes = await agentA
        .post('/api/documents')
        .set('X-Requested-With', 'TrustVault')
        .field('title', `Ownership Lifecycle ${suffix}`)
        .attach('file', Buffer.from(lifecycleContent, 'utf8'), {
          filename: 'lifecycle.txt',
          contentType: 'text/plain',
        });
      expect(uploadRes.status).toBe(201);
      const docId: string = uploadRes.body.document.id;
      const originalSha256: string = uploadRes.body.document.contentSha256;

      const ownerDocsBeforeShare = await agentA.get('/api/documents/mine');
      expect(ownerDocsBeforeShare.status).toBe(200);
      const ownerDocInitial = ownerDocsBeforeShare.body.documents.find(
        (d: { id: string }) => d.id === docId
      );
      expect(ownerDocInitial).toBeDefined();
      expect(ownerDocInitial.activeShareCount).toBe(0);

      // 2. Owner shares with User B (VIEW)
      const shareViewRes = await agentA
        .post(`/api/documents/${docId}/share`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userB.email, permission: 'VIEW' });
      expect(shareViewRes.status).toBe(200);

      // 3. Document REMAINS visible in Owner's My Documents (activeShareCount = 1)
      const ownerDocsAfterShare = await agentA.get('/api/documents/mine');
      expect(ownerDocsAfterShare.status).toBe(200);
      const ownerDocShared = ownerDocsAfterShare.body.documents.find(
        (d: { id: string }) => d.id === docId
      );
      expect(ownerDocShared).toBeDefined();
      expect(ownerDocShared.id).toBe(docId);
      expect(ownerDocShared.activeShareCount).toBe(1);

      // 4. Recipient sees exact same document in Shared With Me, NOT in Recipient's My Documents
      const recipientShared = await agentB.get('/api/documents/shared');
      expect(recipientShared.status).toBe(200);
      const recipientDoc = recipientShared.body.documents.find(
        (d: { id: string }) => d.id === docId
      );
      expect(recipientDoc).toBeDefined();
      expect(recipientDoc.id).toBe(docId);
      expect(recipientDoc.permission).toBe('VIEW');
      expect(recipientDoc.contentSha256).toBe(originalSha256);

      const recipientMine = await agentB.get('/api/documents/mine');
      expect(recipientMine.status).toBe(200);
      expect(
        recipientMine.body.documents.some((d: { id: string }) => d.id === docId)
      ).toBe(false);

      // 5. Verify NO duplicate document copies or blobs exist in PostgreSQL
      const matchingDocs = await db
        .select()
        .from(documents)
        .where(eq(documents.contentSha256, originalSha256));
      expect(matchingDocs.length).toBe(1);

      const matchingBlobs = await db
        .select()
        .from(documentBlobs)
        .where(eq(documentBlobs.documentId, docId));
      expect(matchingBlobs.length).toBe(1);

      // 6. Both owner and recipient view exact same original document; VIEW blocks recipient download
      const ownerView = await agentA.get(`/api/documents/${docId}/view`);
      expect(ownerView.status).toBe(200);
      expect(ownerView.text).toBe(lifecycleContent);

      const ownerDownload = await agentA.get(`/api/documents/${docId}/download`);
      expect(ownerDownload.status).toBe(200);
      expect(ownerDownload.text).toBe(lifecycleContent);

      const recipientView = await agentB.get(`/api/documents/${docId}/view`);
      expect(recipientView.status).toBe(200);
      expect(recipientView.text).toBe(lifecycleContent);

      const recipientDownloadBlocked = await agentB.get(
        `/api/documents/${docId}/download`
      );
      expect(recipientDownloadBlocked.status).toBe(403);

      // 7. Upgrade recipient to DOWNLOAD: allows both viewing and downloading
      const upgradeRes = await agentA
        .patch(`/api/documents/${docId}/permissions/${userB.id}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ permission: 'DOWNLOAD' });
      expect(upgradeRes.status).toBe(200);

      const recipientView2 = await agentB.get(`/api/documents/${docId}/view`);
      expect(recipientView2.status).toBe(200);
      expect(recipientView2.text).toBe(lifecycleContent);

      const recipientDownloadAllowed = await agentB.get(
        `/api/documents/${docId}/download`
      );
      expect(recipientDownloadAllowed.status).toBe(200);
      expect(recipientDownloadAllowed.text).toBe(lifecycleContent);

      // 8. Revoke recipient access: recipient loses access immediately, owner is completely unaffected
      const revokeRes = await agentA
        .post(`/api/documents/${docId}/revoke`)
        .set('X-Requested-With', 'TrustVault')
        .send({ targetUserId: userB.id });
      expect(revokeRes.status).toBe(200);

      // Recipient immediately blocked & removed from Shared With Me
      expect((await agentB.get(`/api/documents/${docId}`)).status).toBe(403);
      expect((await agentB.get(`/api/documents/${docId}/view`)).status).toBe(403);
      expect((await agentB.get(`/api/documents/${docId}/download`)).status).toBe(403);
      const recipientSharedAfterRevoke = await agentB.get('/api/documents/shared');
      expect(
        recipientSharedAfterRevoke.body.documents.some(
          (d: { id: string }) => d.id === docId
        )
      ).toBe(false);

      // Owner's document remains fully intact, visible, viewable, and downloadable
      const ownerDocsAfterRevoke = await agentA.get('/api/documents/mine');
      expect(ownerDocsAfterRevoke.status).toBe(200);
      const ownerDocAfterRevoke = ownerDocsAfterRevoke.body.documents.find(
        (d: { id: string }) => d.id === docId
      );
      expect(ownerDocAfterRevoke).toBeDefined();
      expect(ownerDocAfterRevoke.activeShareCount).toBe(0);

      const ownerDetailsAfterRevoke = await agentA.get(`/api/documents/${docId}`);
      expect(ownerDetailsAfterRevoke.status).toBe(200);

      const ownerViewAfterRevoke = await agentA.get(`/api/documents/${docId}/view`);
      expect(ownerViewAfterRevoke.status).toBe(200);
      expect(ownerViewAfterRevoke.text).toBe(lifecycleContent);

      const ownerDownloadAfterRevoke = await agentA.get(
        `/api/documents/${docId}/download`
      );
      expect(ownerDownloadAfterRevoke.status).toBe(200);
      expect(ownerDownloadAfterRevoke.text).toBe(lifecycleContent);

      // Cleanup test document
      const delRes = await agentA
        .delete(`/api/documents/${docId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(delRes.status).toBe(200);
    });
  });
});
