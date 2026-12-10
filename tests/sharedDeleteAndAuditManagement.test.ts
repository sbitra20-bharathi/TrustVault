import 'dotenv/config';
import crypto from 'crypto';
import request from 'supertest';
import { eq } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import {
  documentBlobs,
  documents,
  permissions,
  users,
} from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import { resetAllRateLimits } from '../src/server/middleware/rateLimit.ts';
import { verifyFullAuditChain } from '../src/server/services/auditService.ts';

const app = createApp();

describe('Shared Documents Deletion & Secure Audit Log Management', () => {
  const suffix = `sdam-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const password = 'VaultTestPassword123';

  const owner = {
    name: 'SDAM Owner',
    email: `owner.${suffix}@trustvault.test`,
    id: '',
  };
  const recipient1 = {
    name: 'SDAM Recipient One',
    email: `recipient1.${suffix}@trustvault.test`,
    id: '',
  };
  const recipient2 = {
    name: 'SDAM Recipient Two',
    email: `recipient2.${suffix}@trustvault.test`,
    id: '',
  };
  const outsider = {
    name: 'SDAM Outsider',
    email: `outsider.${suffix}@trustvault.test`,
    id: '',
  };
  const adminUser = {
    name: 'SDAM Admin',
    email: `admin.${suffix}@trustvault.test`,
    id: '',
  };

  const ownerAgent = request.agent(app);
  const recipient1Agent = request.agent(app);
  const recipient2Agent = request.agent(app);
  const outsiderAgent = request.agent(app);
  const adminAgent = request.agent(app);

  let sharedDocId = '';

  beforeAll(async () => {
    resetAllRateLimits();

    const regs = await Promise.all([
      ownerAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.61')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: owner.name, email: owner.email, password }),
      recipient1Agent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.62')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: recipient1.name, email: recipient1.email, password }),
      recipient2Agent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.63')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: recipient2.name, email: recipient2.email, password }),
      outsiderAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.64')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: outsider.name, email: outsider.email, password }),
      adminAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.65')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: adminUser.name, email: adminUser.email, password }),
    ]);

    for (const r of regs) {
      expect(r.status).toBe(201);
    }

    owner.id = regs[0].body.user.id;
    recipient1.id = regs[1].body.user.id;
    recipient2.id = regs[2].body.user.id;
    outsider.id = regs[3].body.user.id;
    adminUser.id = regs[4].body.user.id;

    // Temporarily promote isolated test admin user (demoted back in afterAll)
    await db
      .update(users)
      .set({ role: 'ADMIN' })
      .where(eq(users.id, adminUser.id));

    // Owner uploads a document and shares with Recipient 1 (DOWNLOAD) and Recipient 2 (VIEW)
    const uploadRes = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `Shared Delete Test ${suffix}`)
      .attach('file', Buffer.from(`TrustVault Shared Delete Content ${suffix}`, 'utf8'), {
        filename: 'shared-delete.txt',
        contentType: 'text/plain',
      });
    expect(uploadRes.status).toBe(201);
    sharedDocId = uploadRes.body.document.id;

    expect(
      (
        await ownerAgent
          .post(`/api/documents/${sharedDocId}/share`)
          .set('X-Requested-With', 'TrustVault')
          .send({ email: recipient1.email, permission: 'DOWNLOAD' })
      ).status
    ).toBe(200);

    expect(
      (
        await ownerAgent
          .post(`/api/documents/${sharedDocId}/share`)
          .set('X-Requested-With', 'TrustVault')
          .send({ email: recipient2.email, permission: 'VIEW' })
      ).status
    ).toBe(200);
  });

  afterAll(async () => {
    if (adminUser.id) {
      await db
        .update(users)
        .set({ role: 'USER' })
        .where(eq(users.id, adminUser.id));
    }
    resetAllRateLimits();
    await pool.end();
  });

  // =========================================================================
  // 1. SHARED DOCUMENTS – DELETE & RECIPIENT REMOVAL
  // =========================================================================
  describe('Shared Documents Deletion & Recipient Removal', () => {
    test('Recipient can remove a shared document from their own list without deleting the original owner document or affecting other recipients', async () => {
      // Recipient 1 cannot delete the owner's document directly
      const forbiddenOwnerDel = await recipient1Agent
        .delete(`/api/documents/${sharedDocId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(forbiddenOwnerDel.status).toBe(403);

      // Outsider cannot remove a document not shared with them
      const outsiderRemove = await outsiderAgent
        .delete(`/api/documents/shared/${sharedDocId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(outsiderRemove.status).toBe(404);

      // Owner cannot use recipient-remove endpoint on their own document
      const ownerWrongEndpoint = await ownerAgent
        .delete(`/api/documents/shared/${sharedDocId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(ownerWrongEndpoint.status).toBe(400);

      // Recipient 1 removes the document from their own shared list
      const removeRes = await recipient1Agent
        .delete(`/api/documents/shared/${sharedDocId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(removeRes.status).toBe(200);

      // Document is immediately gone from Recipient 1's shared list
      const r1Shared = await recipient1Agent.get('/api/documents/shared');
      expect(r1Shared.status).toBe(200);
      expect(
        (r1Shared.body.documents as Array<{ id: string }>).some(
          (d) => d.id === sharedDocId
        )
      ).toBe(false);

      // Recipient 1 cannot access via old links/API requests
      expect((await recipient1Agent.get(`/api/documents/${sharedDocId}`)).status).toBe(403);
      expect((await recipient1Agent.get(`/api/documents/${sharedDocId}/view`)).status).toBe(403);
      expect((await recipient1Agent.get(`/api/documents/${sharedDocId}/download`)).status).toBe(403);

      // Owner's original document remains 100% intact and accessible
      const [docRow] = await db
        .select()
        .from(documents)
        .where(eq(documents.id, sharedDocId))
        .limit(1);
      expect(docRow).toBeDefined();
      expect(docRow.deletedAt).toBeNull();
      expect((await ownerAgent.get(`/api/documents/${sharedDocId}/view`)).status).toBe(200);
      expect((await ownerAgent.get(`/api/documents/${sharedDocId}/download`)).status).toBe(200);

      // Recipient 2's active share remains completely unaffected
      const r2Shared = await recipient2Agent.get('/api/documents/shared');
      expect(r2Shared.status).toBe(200);
      expect(
        (r2Shared.body.documents as Array<{ id: string }>).some(
          (d) => d.id === sharedDocId
        )
      ).toBe(true);
      expect((await recipient2Agent.get(`/api/documents/${sharedDocId}/view`)).status).toBe(200);
    });

    test('Owner deleting a shared document revokes access for all recipients and blocks all old links and API requests', async () => {
      // Re-share with Recipient 1 so multiple recipients are active when owner deletes
      expect(
        (
          await ownerAgent
            .post(`/api/documents/${sharedDocId}/share`)
            .set('X-Requested-With', 'TrustVault')
            .send({ email: recipient1.email, permission: 'DOWNLOAD' })
        ).status
      ).toBe(200);

      // Owner deletes the shared document
      const delRes = await ownerAgent
        .delete(`/api/documents/${sharedDocId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(delRes.status).toBe(200);

      // All permissions for this document are immediately revoked in PostgreSQL
      const permRows = await db
        .select()
        .from(permissions)
        .where(eq(permissions.documentId, sharedDocId));
      expect(permRows.length).toBeGreaterThanOrEqual(2);
      for (const perm of permRows) {
        expect(perm.revokedAt).not.toBeNull();
      }

      // Binary blob is deleted
      const blobs = await db
        .select()
        .from(documentBlobs)
        .where(eq(documentBlobs.documentId, sharedDocId));
      expect(blobs.length).toBe(0);

      // Disappears immediately from owner's My Documents and all recipients' Shared With Me
      const ownerMine = await ownerAgent.get('/api/documents/mine');
      expect(
        (ownerMine.body.documents as Array<{ id: string }>).some(
          (d) => d.id === sharedDocId
        )
      ).toBe(false);

      for (const agent of [recipient1Agent, recipient2Agent]) {
        const sharedRes = await agent.get('/api/documents/shared');
        expect(sharedRes.status).toBe(200);
        expect(
          (sharedRes.body.documents as Array<{ id: string }>).some(
            (d) => d.id === sharedDocId
          )
        ).toBe(false);
      }

      // Old links and direct API requests fail with HTTP 404 for owner, recipients, and outsiders
      for (const agent of [ownerAgent, recipient1Agent, recipient2Agent, outsiderAgent]) {
        expect((await agent.get(`/api/documents/${sharedDocId}`)).status).toBe(404);
        expect((await agent.get(`/api/documents/${sharedDocId}/view`)).status).toBe(404);
        expect((await agent.get(`/api/documents/${sharedDocId}/download`)).status).toBe(404);
      }
    });
  });

  // =========================================================================
  // 2. AUDIT LOGS – PERMANENT IMMUTABILITY & VISIBILITY
  // =========================================================================
  describe('Audit Logs Permanent Immutability & Visibility', () => {
    test('Obsolete POST /api/audit/clear and GET /api/audit/security-events endpoints are permanently removed for all roles', async () => {
      // Unauthenticated -> 401 before route handling
      expect(
        (
          await request(app)
            .post('/api/audit/clear')
            .set('X-Requested-With', 'TrustVault')
            .send({ confirmed: true })
        ).status
      ).toBe(401);
      expect((await request(app).get('/api/audit/security-events')).status).toBe(401);

      // All authenticated roles (ordinary users AND admins) receive HTTP 404
      for (const agent of [ownerAgent, recipient1Agent, outsiderAgent, adminAgent]) {
        const clearRes = await agent
          .post('/api/audit/clear')
          .set('X-Requested-With', 'TrustVault')
          .send({ confirmed: true, reason: 'Clear must be permanently disabled' });
        expect(clearRes.status).toBe(404);

        const legacyEventsRes = await agent.get('/api/audit/security-events');
        expect(legacyEventsRes.status).toBe(404);
      }
    });

    test('Audit logs remain permanently visible and protected against modification or deletion at both API and PostgreSQL layers', async () => {
      // Admin and owner both see permanent audit entries for the deleted document
      const adminAuditRes = await adminAgent.get(`/api/audit?documentId=${sharedDocId}`);
      expect(adminAuditRes.status).toBe(200);
      expect((adminAuditRes.body.logs as Array<{ action: string }>).length).toBeGreaterThanOrEqual(4);

      const ownerAuditRes = await ownerAgent.get(`/api/audit?documentId=${sharedDocId}`);
      expect(ownerAuditRes.status).toBe(200);
      expect((ownerAuditRes.body.logs as Array<{ action: string }>).length).toBe(
        (adminAuditRes.body.logs as Array<{ action: string }>).length
      );

      const firstLogId: string = (adminAuditRes.body.logs as Array<{ id: string }>)[0].id;

      // Neither admin nor ordinary users can edit or delete audit_logs via API
      for (const agent of [ownerAgent, adminAgent]) {
        expect(
          (
            await agent
              .put(`/api/audit/${firstLogId}`)
              .set('X-Requested-With', 'TrustVault')
              .send({ action: 'LOGIN' })
          ).status
        ).toBe(404);
        expect(
          (
            await agent
              .patch(`/api/audit/${firstLogId}`)
              .set('X-Requested-With', 'TrustVault')
              .send({ action: 'LOGIN' })
          ).status
        ).toBe(404);
        expect(
          (
            await agent
              .delete(`/api/audit/${firstLogId}`)
              .set('X-Requested-With', 'TrustVault')
          ).status
        ).toBe(404);
        expect(
          (
            await agent
              .delete('/api/audit')
              .set('X-Requested-With', 'TrustVault')
          ).status
        ).toBe(404);
      }

      // Live SHA-256 hash-chain verification passes on audit_logs
      const verifyRes = await adminAgent.get('/api/audit/verify');
      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.verification.valid).toBe(true);
      expect((await verifyFullAuditChain()).valid).toBe(true);

      // PostgreSQL UPDATE, DELETE, and TRUNCATE remain strictly blocked on audit_logs
      await expect(
        pool.query('UPDATE audit_logs SET action = $1 WHERE id = $2', ['LOGIN', firstLogId])
      ).rejects.toThrow(/append-only|prohibited/i);

      await expect(
        pool.query('DELETE FROM audit_logs WHERE id = $1', [firstLogId])
      ).rejects.toThrow(/append-only|prohibited/i);

      await expect(
        pool.query('TRUNCATE TABLE audit_logs')
      ).rejects.toThrow(/append-only|prohibited|permission denied/i);

      const triggerCheck = await pool.query<{ tgname: string }>(
        `SELECT t.tgname
         FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid
         WHERE c.relname = 'audit_logs'
           AND NOT t.tgisinternal
           AND t.tgenabled <> 'D'`
      );
      expect(triggerCheck.rows.map((r) => r.tgname)).toEqual(
        expect.arrayContaining([
          'trg_audit_logs_no_update_delete',
          'trg_audit_logs_no_truncate',
        ])
      );
    });
  });
});
