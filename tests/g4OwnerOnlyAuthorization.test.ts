import 'dotenv/config';
import crypto from 'crypto';
import request from 'supertest';
import { and, asc, eq, gte, isNull } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import { auditLogs, documents, permissions, sessions, users } from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import { SESSION_COOKIE_NAME } from '../src/server/middleware/auth.ts';
import { resetAllRateLimits } from '../src/server/middleware/rateLimit.ts';
import { generateSessionToken, hashSessionToken } from '../src/server/utils/crypto.ts';

const app = createApp();

describe('G4 — Owner-Only Authorization Verification (Sneha Non-Owner vs. Owner Document)', () => {
  const suffix = `g4-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const password = 'VaultTestPassword123';

  const owner = {
    name: 'G4 Owner',
    email: `owner.${suffix}@trustvault.test`,
    id: '',
  };

  const sneha = {
    name: 'Sneha Non-Owner',
    email: `sneha.${suffix}@trustvault.test`,
    id: '',
  };

  const collaborator = {
    name: 'Existing Recipient',
    email: `collab.${suffix}@trustvault.test`,
    id: '',
  };

  const outsider = {
    name: 'Unrelated User',
    email: `outsider.${suffix}@trustvault.test`,
    id: '',
  };

  const ownerAgent = request.agent(app);
  const snehaAgent = request.agent(app);
  const collabAgent = request.agent(app);
  const outsiderAgent = request.agent(app);

  let sharedDocId = '';
  let privateDocId = '';
  let startSeq = 0;

  async function countOwnerOnlyAuditsByActor(
    actorUserId: string,
    documentId: string
  ): Promise<number> {
    const rows = await db
      .select()
      .from(auditLogs)
      .where(
        and(
          gte(auditLogs.sequenceNumber, startSeq),
          eq(auditLogs.actorUserId, actorUserId),
          eq(auditLogs.documentId, documentId)
        )
      );
    return rows.filter((r) => ['SHARE', 'REVOKE', 'DELETE'].includes(r.action)).length;
  }

  beforeAll(async () => {
    resetAllRateLimits();

    const latest = await db
      .select({ seq: auditLogs.sequenceNumber })
      .from(auditLogs)
      .orderBy(asc(auditLogs.sequenceNumber));
    startSeq = latest.length > 0 ? latest[latest.length - 1].seq + 1 : 1;

    const regs = await Promise.all([
      ownerAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.31')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: owner.name, email: owner.email, password }),
      snehaAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.32')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: sneha.name, email: sneha.email, password }),
      collabAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.33')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: collaborator.name, email: collaborator.email, password }),
      outsiderAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.34')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: outsider.name, email: outsider.email, password }),
    ]);

    expect(regs[0].status).toBe(201);
    expect(regs[1].status).toBe(201);
    expect(regs[2].status).toBe(201);
    expect(regs[3].status).toBe(201);

    owner.id = regs[0].body.user.id;
    sneha.id = regs[1].body.user.id;
    collaborator.id = regs[2].body.user.id;
    outsider.id = regs[3].body.user.id;

    // 1. Owner uploads a document and shares it with collaborator (VIEW) and Sneha (DOWNLOAD)
    const uploadShared = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `G4 Shared Owner Doc ${suffix}`)
      .attach('file', Buffer.from(`%PDF-1.4\n% G4 Shared Doc (${suffix})\n%%EOF\n`), {
        filename: 'g4-shared.pdf',
        contentType: 'application/pdf',
      });
    expect(uploadShared.status).toBe(201);
    sharedDocId = uploadShared.body.document.id;

    const shareCollab = await ownerAgent
      .post(`/api/documents/${sharedDocId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: collaborator.email, permission: 'VIEW' });
    expect(shareCollab.status).toBe(200);

    const shareSneha = await ownerAgent
      .post(`/api/documents/${sharedDocId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: sneha.email, permission: 'DOWNLOAD' });
    expect(shareSneha.status).toBe(200);

    // 2. Owner uploads a second strictly private document (never shared with Sneha)
    const uploadPrivate = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `G4 Private Owner Doc ${suffix}`)
      .attach('file', Buffer.from(`%PDF-1.4\n% G4 Private Doc (${suffix})\n%%EOF\n`), {
        filename: 'g4-private.pdf',
        contentType: 'application/pdf',
      });
    expect(uploadPrivate.status).toBe(201);
    privateDocId = uploadPrivate.body.document.id;
  });

  afterAll(async () => {
    for (const docId of [sharedDocId, privateDocId]) {
      if (docId) {
        await ownerAgent
          .delete(`/api/documents/${docId}`)
          .set('X-Requested-With', 'TrustVault');
      }
    }
    resetAllRateLimits();
    await pool.end();
  });

  test('UI authorization metadata hides owner-only controls from Sneha (canManage=false, empty permissions list, excluded from /mine)', async () => {
    // Even with DOWNLOAD access, Sneha does NOT own the document and cannot manage it
    const detailsRes = await snehaAgent.get(`/api/documents/${sharedDocId}`);
    expect(detailsRes.status).toBe(200);
    expect(detailsRes.body.document.isOwner).toBe(false);
    expect(detailsRes.body.document.canManage).toBe(false);
    expect(detailsRes.body.document.effectivePermission).toBe('DOWNLOAD');
    expect(detailsRes.body.permissions).toEqual([]);

    // Owner's documents never appear in Sneha's My Documents (which drives ShareDocumentPage dropdown)
    const mineRes = await snehaAgent.get('/api/documents/mine');
    expect(mineRes.status).toBe(200);
    const mineIds = (mineRes.body.documents as Array<{ id: string }>).map((d) => d.id);
    expect(mineIds).not.toContain(sharedDocId);
    expect(mineIds).not.toContain(privateDocId);
  });

  test('Sneha (even with DOWNLOAD permission) is rejected with HTTP 403/404 on Grant, Update Permission, Revoke, Audit, and Delete APIs', async () => {
    // Attempt to grant access to outsider
    const grantRes = await snehaAgent
      .post(`/api/documents/${sharedDocId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: outsider.email, permission: 'VIEW' });
    expect([403, 404]).toContain(grantRes.status);

    // Attempt to modify collaborator's permission
    const patchRes = await snehaAgent
      .patch(`/api/documents/${sharedDocId}/permissions/${collaborator.id}`)
      .set('X-Requested-With', 'TrustVault')
      .send({ permission: 'DOWNLOAD' });
    expect([403, 404]).toContain(patchRes.status);

    // Attempt to revoke collaborator's access via POST /revoke
    const revokePostRes = await snehaAgent
      .post(`/api/documents/${sharedDocId}/revoke`)
      .set('X-Requested-With', 'TrustVault')
      .send({ targetUserId: collaborator.id });
    expect([403, 404]).toContain(revokePostRes.status);

    // Attempt to revoke collaborator's access via DELETE /permissions/:targetUserId
    const revokeDelRes = await snehaAgent
      .delete(`/api/documents/${sharedDocId}/permissions/${collaborator.id}`)
      .set('X-Requested-With', 'TrustVault');
    expect([403, 404]).toContain(revokeDelRes.status);

    // Attempt to read owner-only audit trail
    const auditRes = await snehaAgent.get(`/api/documents/${sharedDocId}/audit`);
    expect([403, 404]).toContain(auditRes.status);

    // Attempt to delete the owner's document
    const deleteRes = await snehaAgent
      .delete(`/api/documents/${sharedDocId}`)
      .set('X-Requested-With', 'TrustVault');
    expect([403, 404]).toContain(deleteRes.status);

    // Zero unauthorized SHARE/REVOKE/DELETE audit entries were created
    expect(await countOwnerOnlyAuditsByActor(sneha.id, sharedDocId)).toBe(0);

    // Owner still has full access and existing permissions remain completely unchanged
    const ownerDetails = await ownerAgent.get(`/api/documents/${sharedDocId}`);
    expect(ownerDetails.status).toBe(200);
    expect(ownerDetails.body.document.isOwner).toBe(true);

    const activePerms = (
      ownerDetails.body.permissions as Array<{
        userId: string;
        permission: string;
        revokedAt: string | null;
      }>
    ).filter((p) => !p.revokedAt);

    expect(activePerms.length).toBe(2);
    expect(
      activePerms.find((p) => p.userId === collaborator.id)?.permission
    ).toBe('VIEW');
    expect(activePerms.find((p) => p.userId === sneha.id)?.permission).toBe('DOWNLOAD');
    expect(activePerms.find((p) => p.userId === outsider.id)).toBeUndefined();

    const ownerView = await ownerAgent.get(`/api/documents/${sharedDocId}/view`);
    expect(ownerView.status).toBe(200);
    const ownerDownload = await ownerAgent.get(`/api/documents/${sharedDocId}/download`);
    expect(ownerDownload.status).toBe(200);

    // Collaborator still retains VIEW access (was NOT revoked by Sneha)
    const collabView = await collabAgent.get(`/api/documents/${sharedDocId}/view`);
    expect(collabView.status).toBe(200);

    // Outsider still has NO access (was NOT granted by Sneha)
    const outsiderView = await outsiderAgent.get(`/api/documents/${sharedDocId}/view`);
    expect([403, 404]).toContain(outsiderView.status);
  });

  test('Sneha (with no access) is rejected with HTTP 403/404 when attempting to Grant, Revoke, or Delete a private document', async () => {
    const grantRes = await snehaAgent
      .post(`/api/documents/${privateDocId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: sneha.email, permission: 'DOWNLOAD' });
    expect([403, 404]).toContain(grantRes.status);

    const revokeRes = await snehaAgent
      .post(`/api/documents/${privateDocId}/revoke`)
      .set('X-Requested-With', 'TrustVault')
      .send({ targetUserId: owner.id });
    expect([403, 404]).toContain(revokeRes.status);

    const deleteRes = await snehaAgent
      .delete(`/api/documents/${privateDocId}`)
      .set('X-Requested-With', 'TrustVault');
    expect([403, 404]).toContain(deleteRes.status);

    expect(await countOwnerOnlyAuditsByActor(sneha.id, privateDocId)).toBe(0);

    // Private document remains intact and unshared
    const ownerDetails = await ownerAgent.get(`/api/documents/${privateDocId}`);
    expect(ownerDetails.status).toBe(200);
    expect(ownerDetails.body.permissions).toEqual([]);
  });

  test('Live Sneha account (sneha@gmail.com) is rejected with HTTP 403/404 on Grant, Revoke, and Delete of live owner document while owner access and permissions remain unchanged', async () => {
    const [liveSneha] = await db
      .select()
      .from(users)
      .where(eq(users.email, 'sneha@gmail.com'))
      .limit(1);

    const [liveOwner] = await db
      .select()
      .from(users)
      .where(eq(users.email, 'sbitra21@gmail.com'))
      .limit(1);

    if (!liveSneha || !liveOwner) {
      return;
    }

    // Pick an active document owned by sbitra21@gmail.com with an active recipient permission
    const ownerDocs = await db
      .select()
      .from(documents)
      .where(and(eq(documents.ownerId, liveOwner.id), isNull(documents.deletedAt)));

    const targetDoc = ownerDocs[0];
    if (!targetDoc) {
      return;
    }

    const permsBefore = await db
      .select()
      .from(permissions)
      .where(eq(permissions.documentId, targetDoc.id));

    const existingRecipientId =
      permsBefore.find((p) => !p.revokedAt)?.userId || liveOwner.id;

    // Create temporary server-side sessions for live Sneha and live Owner (cleaned up in finally)
    const snehaRawToken = generateSessionToken();
    const ownerRawToken = generateSessionToken();

    const [snehaSession] = await db
      .insert(sessions)
      .values({
        tokenHash: hashSessionToken(snehaRawToken),
        userId: liveSneha.id,
        ipAddress: '127.0.0.1',
        userAgent: 'TrustVault-G4-Sneha-Check',
        expiresAt: new Date(Date.now() + 5 * 60 * 1000),
      })
      .returning({ id: sessions.id });

    const [ownerSession] = await db
      .insert(sessions)
      .values({
        tokenHash: hashSessionToken(ownerRawToken),
        userId: liveOwner.id,
        ipAddress: '127.0.0.1',
        userAgent: 'TrustVault-G4-Owner-Check',
        expiresAt: new Date(Date.now() + 5 * 60 * 1000),
      })
      .returning({ id: sessions.id });

    try {
      const snehaCookie = `${SESSION_COOKIE_NAME}=${encodeURIComponent(snehaRawToken)}`;
      const ownerCookie = `${SESSION_COOKIE_NAME}=${encodeURIComponent(ownerRawToken)}`;

      // Confirm authentication as sneha@gmail.com
      const meRes = await request(app).get('/api/auth/me').set('Cookie', snehaCookie);
      expect(meRes.status).toBe(200);
      expect(meRes.body.user.email).toBe('sneha@gmail.com');
      expect(meRes.body.user.role).toBe('USER');

      // 1. Grant access attempt -> 403
      const grantRes = await request(app)
        .post(`/api/documents/${targetDoc.id}/share`)
        .set('Cookie', snehaCookie)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: 'sneha@gmail.com', permission: 'DOWNLOAD' });
      expect([403, 404]).toContain(grantRes.status);

      // 2. Update permission attempt -> 403
      const patchRes = await request(app)
        .patch(`/api/documents/${targetDoc.id}/permissions/${existingRecipientId}`)
        .set('Cookie', snehaCookie)
        .set('X-Requested-With', 'TrustVault')
        .send({ permission: 'DOWNLOAD' });
      expect([403, 404]).toContain(patchRes.status);

      // 3. Revoke access attempts (POST & DELETE) -> 403
      const revokePostRes = await request(app)
        .post(`/api/documents/${targetDoc.id}/revoke`)
        .set('Cookie', snehaCookie)
        .set('X-Requested-With', 'TrustVault')
        .send({ targetUserId: existingRecipientId });
      expect([403, 404]).toContain(revokePostRes.status);

      const revokeDelRes = await request(app)
        .delete(`/api/documents/${targetDoc.id}/permissions/${existingRecipientId}`)
        .set('Cookie', snehaCookie)
        .set('X-Requested-With', 'TrustVault');
      expect([403, 404]).toContain(revokeDelRes.status);

      // 4. Delete document attempt -> 403
      const deleteRes = await request(app)
        .delete(`/api/documents/${targetDoc.id}`)
        .set('Cookie', snehaCookie)
        .set('X-Requested-With', 'TrustVault');
      expect([403, 404]).toContain(deleteRes.status);

      // Verify document and permissions are completely unchanged in PostgreSQL
      const [docAfter] = await db
        .select()
        .from(documents)
        .where(eq(documents.id, targetDoc.id))
        .limit(1);
      expect(docAfter).toBeDefined();
      expect(docAfter.deletedAt).toBeNull();

      const permsAfter = await db
        .select()
        .from(permissions)
        .where(eq(permissions.documentId, targetDoc.id));

      const snapshot = (rows: typeof permsBefore) =>
        rows
          .map((r) => ({
            userId: r.userId,
            permission: r.permission,
            revokedAt: r.revokedAt ? r.revokedAt.toISOString() : null,
          }))
          .sort((a, b) => a.userId.localeCompare(b.userId));

      expect(snapshot(permsAfter)).toEqual(snapshot(permsBefore));

      // Verify owner can still access metadata cleanly (GET /documents/:id does not pollute VIEW audit logs)
      const ownerDetailsRes = await request(app)
        .get(`/api/documents/${targetDoc.id}`)
        .set('Cookie', ownerCookie);
      expect(ownerDetailsRes.status).toBe(200);
      expect(ownerDetailsRes.body.document.isOwner).toBe(true);
      expect(ownerDetailsRes.body.document.canManage).toBe(true);
    } finally {
      await db.delete(sessions).where(eq(sessions.id, snehaSession.id));
      await db.delete(sessions).where(eq(sessions.id, ownerSession.id));
    }
  });
});
