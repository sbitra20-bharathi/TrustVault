import 'dotenv/config';
import crypto from 'crypto';
import request from 'supertest';
import { and, asc, eq, gte } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import {
  auditLogs,
  documentBlobs,
  documents,
  permissions,
  users,
} from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import { verifyFullAuditChain } from '../src/server/services/auditService.ts';

const app = createApp();

describe('TrustVault Complete Document-Sharing Workflow (Real Backend & PostgreSQL)', () => {
  const suffix = `wf-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const password = 'WorkflowPass123';

  const owner = {
    name: 'Workflow Owner',
    email: `owner.${suffix}@trustvault.test`,
    password,
    id: '',
  };
  const userB = {
    name: 'Workflow Recipient B',
    email: `recipient.${suffix}@trustvault.test`,
    password,
    id: '',
  };
  const unrelatedUser = {
    name: 'Workflow Outsider C',
    email: `outsider.${suffix}@trustvault.test`,
    password,
    id: '',
  };
  const adminUser = {
    name: 'Workflow Admin',
    email: `admin.${suffix}@trustvault.test`,
    password,
    id: '',
  };

  const ownerAgent = request.agent(app);
  const userBAgent = request.agent(app);
  const unrelatedAgent = request.agent(app);
  const adminAgent = request.agent(app);

  const primaryPdfBytes = Buffer.from(
    `%PDF-1.4\n% Workflow Primary Document [${suffix}]\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n`,
    'utf8'
  );
  const secondPrivateContent = `Owner Second Unshared Private File [${suffix}]`;

  let primaryDocId = '';
  let secondPrivateDocId = '';
  let adminGovernanceDocId = '';
  let startSeq = 0;

  async function countAudits(filter: {
    action: string;
    documentId?: string;
    actorUserId?: string;
    targetUserId?: string;
  }): Promise<number> {
    const rows = await db
      .select()
      .from(auditLogs)
      .where(gte(auditLogs.sequenceNumber, startSeq));

    return rows.filter((r) => {
      if (r.action !== filter.action) return false;
      if (filter.documentId && r.documentId !== filter.documentId) return false;
      if (filter.actorUserId && r.actorUserId !== filter.actorUserId) return false;
      if (filter.targetUserId && r.targetUserId !== filter.targetUserId) return false;
      return true;
    }).length;
  }

  async function getRawBuffer(
    agent: ReturnType<typeof request.agent>,
    url: string
  ) {
    return agent
      .get(url)
      .buffer(true)
      .parse((res, cb) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => cb(null, Buffer.concat(chunks)));
      });
  }

  beforeAll(async () => {
    const latest = await db
      .select({ seq: auditLogs.sequenceNumber })
      .from(auditLogs)
      .orderBy(asc(auditLogs.sequenceNumber));
    startSeq = latest.length > 0 ? latest[latest.length - 1].seq + 1 : 1;

    const regOwner = await ownerAgent
      .post('/api/auth/register')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: owner.name, email: owner.email, password: owner.password });
    expect(regOwner.status).toBe(201);
    owner.id = regOwner.body.user.id;

    const regB = await userBAgent
      .post('/api/auth/register')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: userB.name, email: userB.email, password: userB.password });
    expect(regB.status).toBe(201);
    userB.id = regB.body.user.id;

    const regC = await unrelatedAgent
      .post('/api/auth/register')
      .set('X-Requested-With', 'TrustVault')
      .send({
        name: unrelatedUser.name,
        email: unrelatedUser.email,
        password: unrelatedUser.password,
      });
    expect(regC.status).toBe(201);
    unrelatedUser.id = regC.body.user.id;

    const regAdmin = await adminAgent
      .post('/api/auth/register')
      .set('X-Requested-With', 'TrustVault')
      .send({
        name: adminUser.name,
        email: adminUser.email,
        password: adminUser.password,
      });
    expect(regAdmin.status).toBe(201);
    adminUser.id = regAdmin.body.user.id;
  });

  afterAll(async () => {
    // Restore temporary test admin back to USER so live bootstrap state is never affected
    if (adminUser.id) {
      await db
        .update(users)
        .set({ role: 'USER' })
        .where(eq(users.id, adminUser.id));
    }

    // Soft-delete any remaining test documents so the live UI stays clean
    for (const id of [primaryDocId, secondPrivateDocId, adminGovernanceDocId]) {
      if (!id) continue;
      const [doc] = await db
        .select({ deletedAt: documents.deletedAt })
        .from(documents)
        .where(eq(documents.id, id))
        .limit(1);
      if (doc && !doc.deletedAt) {
        await ownerAgent
          .delete(`/api/documents/${id}`)
          .set('X-Requested-With', 'TrustVault');
      }
    }

    await pool.end();
  });

  test('Scenario 1: Owner logs in and uploads a private document with exact LOGIN and UPLOAD audit entries', async () => {
    const loginBefore = await countAudits({
      action: 'LOGIN',
      actorUserId: owner.id,
    });

    // Explicit login creates exactly 1 LOGIN audit entry
    const loginRes = await ownerAgent
      .post('/api/auth/login')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: owner.email, password: owner.password });
    expect(loginRes.status).toBe(200);
    expect(loginRes.headers['set-cookie']?.[0]).toMatch(/HttpOnly/i);

    const loginAfter = await countAudits({
      action: 'LOGIN',
      actorUserId: owner.id,
    });
    expect(loginAfter).toBe(loginBefore + 1);

    // Owner uploads primary PDF privately
    const uploadRes = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `Quarterly Financial Brief ${suffix}`)
      .field('description', 'Private PDF uploaded by owner')
      .attach('file', primaryPdfBytes, {
        filename: 'quarterly-brief.pdf',
        contentType: 'application/pdf',
      });

    expect(uploadRes.status).toBe(201);
    primaryDocId = uploadRes.body.document.id;
    expect(primaryDocId).toBeTruthy();
    expect(uploadRes.body.document.storageKey).toBeUndefined();

    // Appears in owner's My Documents as private (0 shares)
    const mineRes = await ownerAgent.get('/api/documents/mine');
    expect(mineRes.status).toBe(200);
    const listed = mineRes.body.documents.find(
      (d: { id: string }) => d.id === primaryDocId
    );
    expect(listed).toBeDefined();
    expect(listed.activeShareCount).toBe(0);

    // Binary stored in private PostgreSQL table (never public URL)
    const [blobRow] = await db
      .select()
      .from(documentBlobs)
      .where(eq(documentBlobs.documentId, primaryDocId))
      .limit(1);
    expect(blobRow).toBeDefined();
    expect(Buffer.compare(Buffer.from(blobRow.content), primaryPdfBytes)).toBe(0);

    // Exactly 1 UPLOAD audit entry recorded
    expect(
      await countAudits({
        action: 'UPLOAD',
        documentId: primaryDocId,
        actorUserId: owner.id,
      })
    ).toBe(1);

    // Upload a second private document (never shared) for Scenario 5 ID manipulation checks
    const secondRes = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `Unshared Private Secret ${suffix}`)
      .attach('file', Buffer.from(secondPrivateContent, 'utf8'), {
        filename: 'private-secret.txt',
        contentType: 'text/plain',
      });
    expect(secondRes.status).toBe(201);
    secondPrivateDocId = secondRes.body.document.id;
  });

  test('Scenario 2: An unrelated user cannot view or download the private document', async () => {
    const metaRes = await unrelatedAgent.get(`/api/documents/${primaryDocId}`);
    const viewRes = await unrelatedAgent.get(`/api/documents/${primaryDocId}/view`);
    const downloadRes = await unrelatedAgent.get(
      `/api/documents/${primaryDocId}/download`
    );

    expect(metaRes.status).toBe(403);
    expect(viewRes.status).toBe(403);
    expect(downloadRes.status).toBe(403);

    // Unrelated user also does not see it in Shared With Me
    const sharedRes = await unrelatedAgent.get('/api/documents/shared');
    expect(sharedRes.status).toBe(200);
    expect(
      sharedRes.body.documents.some((d: { id: string }) => d.id === primaryDocId)
    ).toBe(false);

    // Denied attempts must create 0 VIEW and 0 DOWNLOAD audit entries
    expect(
      await countAudits({
        action: 'VIEW',
        documentId: primaryDocId,
        actorUserId: unrelatedUser.id,
      })
    ).toBe(0);
    expect(
      await countAudits({
        action: 'DOWNLOAD',
        documentId: primaryDocId,
        actorUserId: unrelatedUser.id,
      })
    ).toBe(0);
  });

  test('Scenario 3: Owner shares the document with User B using VIEW permission', async () => {
    const shareRes = await ownerAgent
      .post(`/api/documents/${primaryDocId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userB.email, permission: 'VIEW' });

    expect(shareRes.status).toBe(200);
    expect(shareRes.body.permission.permission).toBe('VIEW');
    expect(shareRes.body.permission.userEmail).toBe(userB.email);

    // Owner still sees the document in My Documents with activeShareCount = 1
    const ownerMine = await ownerAgent.get('/api/documents/mine');
    expect(ownerMine.status).toBe(200);
    const ownerEntry = ownerMine.body.documents.find(
      (d: { id: string }) => d.id === primaryDocId
    );
    expect(ownerEntry).toBeDefined();
    expect(ownerEntry.activeShareCount).toBe(1);

    // User B sees the exact document in Shared With Me with VIEW permission
    const userBShared = await userBAgent.get('/api/documents/shared');
    expect(userBShared.status).toBe(200);
    const sharedEntry = userBShared.body.documents.find(
      (d: { id: string }) => d.id === primaryDocId
    );
    expect(sharedEntry).toBeDefined();
    expect(sharedEntry.permission).toBe('VIEW');

    // Exactly 1 SHARE audit entry created
    expect(
      await countAudits({
        action: 'SHARE',
        documentId: primaryDocId,
        actorUserId: owner.id,
        targetUserId: userB.id,
      })
    ).toBe(1);
  });

  test('Scenario 4: User B can view the document inline but cannot download it', async () => {
    // Metadata confirms VIEW-only
    const detailsRes = await userBAgent.get(`/api/documents/${primaryDocId}`);
    expect(detailsRes.status).toBe(200);
    expect(detailsRes.body.document.effectivePermission).toBe('VIEW');
    expect(detailsRes.body.document.canDownload).toBe(false);
    expect(detailsRes.body.document.canManage).toBe(false);

    // Inline view succeeds and returns the exact PDF bytes
    const viewRes = await getRawBuffer(
      userBAgent,
      `/api/documents/${primaryDocId}/view`
    );
    expect(viewRes.status).toBe(200);
    expect(viewRes.headers['content-type']).toMatch(/application\/pdf/i);
    expect(viewRes.headers['content-disposition']).toMatch(/^inline;/i);
    expect(viewRes.headers['cache-control']).toMatch(/no-store/i);
    expect(viewRes.headers['accept-ranges']).toBe('none');
    expect(Buffer.compare(viewRes.body as Buffer, primaryPdfBytes)).toBe(0);

    // Exactly 1 VIEW audit entry created for User B
    expect(
      await countAudits({
        action: 'VIEW',
        documentId: primaryDocId,
        actorUserId: userB.id,
      })
    ).toBe(1);

    // Download attempt is strictly blocked with 403
    const downloadRes = await userBAgent.get(
      `/api/documents/${primaryDocId}/download`
    );
    expect(downloadRes.status).toBe(403);

    // Failed download creates 0 DOWNLOAD audit entries
    expect(
      await countAudits({
        action: 'DOWNLOAD',
        documentId: primaryDocId,
        actorUserId: userB.id,
      })
    ).toBe(0);
  });

  test('Scenario 5: User B cannot bypass authorization via direct API requests or document ID manipulation', async () => {
    // Unauthenticated direct API access is rejected with 401
    expect((await request(app).get(`/api/documents/${primaryDocId}`)).status).toBe(401);
    expect((await request(app).get(`/api/documents/${primaryDocId}/view`)).status).toBe(
      401
    );
    expect(
      (await request(app).get(`/api/documents/${primaryDocId}/download`)).status
    ).toBe(401);

    // Changing document ID to Owner's other unshared document is rejected with 403
    expect((await userBAgent.get(`/api/documents/${secondPrivateDocId}`)).status).toBe(
      403
    );
    expect(
      (await userBAgent.get(`/api/documents/${secondPrivateDocId}/view`)).status
    ).toBe(403);
    expect(
      (await userBAgent.get(`/api/documents/${secondPrivateDocId}/download`)).status
    ).toBe(403);

    // Guessed random UUID and malformed ID return 404
    const guessedUuid = crypto.randomUUID();
    expect((await userBAgent.get(`/api/documents/${guessedUuid}/view`)).status).toBe(
      404
    );
    expect(
      (await userBAgent.get(`/api/documents/${guessedUuid}/download`)).status
    ).toBe(404);
    expect((await userBAgent.get('/api/documents/../../../etc/passwd')).status).toBe(
      404
    );

    // Standard user cannot enumerate registered emails via /api/auth/users/lookup
    const enumRes = await userBAgent.get(
      `/api/auth/users/lookup?email=${encodeURIComponent(owner.email)}`
    );
    expect(enumRes.status).toBe(403);
  });

  test('Scenario 6 & 7: Owner revokes User B access and User B immediately loses access across all endpoints', async () => {
    const revokeRes = await ownerAgent
      .post(`/api/documents/${primaryDocId}/revoke`)
      .set('X-Requested-With', 'TrustVault')
      .send({ targetUserId: userB.id });
    expect(revokeRes.status).toBe(200);

    // Database permission row is marked revoked immediately
    const [permRow] = await db
      .select()
      .from(permissions)
      .where(
        and(
          eq(permissions.documentId, primaryDocId),
          eq(permissions.userId, userB.id)
        )
      )
      .limit(1);
    expect(permRow).toBeDefined();
    expect(permRow.revokedAt).not.toBeNull();

    // Exactly 1 REVOKE audit entry recorded
    expect(
      await countAudits({
        action: 'REVOKE',
        documentId: primaryDocId,
        actorUserId: owner.id,
        targetUserId: userB.id,
      })
    ).toBe(1);

    // All previously working URLs & API endpoints are rejected immediately
    expect((await userBAgent.get(`/api/documents/${primaryDocId}`)).status).toBe(403);
    expect((await userBAgent.get(`/api/documents/${primaryDocId}/view`)).status).toBe(
      403
    );
    expect(
      (await userBAgent.get(`/api/documents/${primaryDocId}/download`)).status
    ).toBe(403);

    // Document disappears immediately from User B's Shared With Me
    const sharedAfterRevoke = await userBAgent.get('/api/documents/shared');
    expect(sharedAfterRevoke.status).toBe(200);
    expect(
      sharedAfterRevoke.body.documents.some(
        (d: { id: string }) => d.id === primaryDocId
      )
    ).toBe(false);

    // Failed post-revocation attempts do NOT add VIEW or DOWNLOAD audit entries
    expect(
      await countAudits({
        action: 'VIEW',
        documentId: primaryDocId,
        actorUserId: userB.id,
      })
    ).toBe(1);
    expect(
      await countAudits({
        action: 'DOWNLOAD',
        documentId: primaryDocId,
        actorUserId: userB.id,
      })
    ).toBe(0);
  });

  test('Scenario 8: Owner can still view and download their document after revoking User B', async () => {
    const ownerMine = await ownerAgent.get('/api/documents/mine');
    expect(ownerMine.status).toBe(200);
    const ownerDoc = ownerMine.body.documents.find(
      (d: { id: string }) => d.id === primaryDocId
    );
    expect(ownerDoc).toBeDefined();
    expect(ownerDoc.activeShareCount).toBe(0);

    const ownerDetails = await ownerAgent.get(`/api/documents/${primaryDocId}`);
    expect(ownerDetails.status).toBe(200);
    expect(ownerDetails.body.document.isOwner).toBe(true);
    expect(ownerDetails.body.document.canDownload).toBe(true);

    const ownerView = await getRawBuffer(
      ownerAgent,
      `/api/documents/${primaryDocId}/view`
    );
    expect(ownerView.status).toBe(200);
    expect(Buffer.compare(ownerView.body as Buffer, primaryPdfBytes)).toBe(0);

    const ownerDownload = await getRawBuffer(
      ownerAgent,
      `/api/documents/${primaryDocId}/download`
    );
    expect(ownerDownload.status).toBe(200);
    expect(ownerDownload.headers['content-disposition']).toMatch(/^attachment;/i);
    expect(Buffer.compare(ownerDownload.body as Buffer, primaryPdfBytes)).toBe(0);

    // Exactly 1 VIEW and 1 DOWNLOAD audit entry for the owner on primaryDocId
    expect(
      await countAudits({
        action: 'VIEW',
        documentId: primaryDocId,
        actorUserId: owner.id,
      })
    ).toBe(1);
    expect(
      await countAudits({
        action: 'DOWNLOAD',
        documentId: primaryDocId,
        actorUserId: owner.id,
      })
    ).toBe(1);
  });

  test('Scenario 9: Only the owner or an explicitly authorized admin can share, revoke, and delete documents', async () => {
    // Owner uploads a document dedicated to governance testing and grants DOWNLOAD to User B
    const uploadRes = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `Governance Test Doc ${suffix}`)
      .attach('file', Buffer.from(`Governance doc [${suffix}]`, 'utf8'), {
        filename: 'governance.txt',
        contentType: 'text/plain',
      });
    expect(uploadRes.status).toBe(201);
    adminGovernanceDocId = uploadRes.body.document.id;

    const grantDownload = await ownerAgent
      .post(`/api/documents/${adminGovernanceDocId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userB.email, permission: 'DOWNLOAD' });
    expect(grantDownload.status).toBe(200);

    // Even with DOWNLOAD access, User B cannot share, revoke, read audit logs, or delete
    expect(
      (
        await userBAgent
          .post(`/api/documents/${adminGovernanceDocId}/share`)
          .set('X-Requested-With', 'TrustVault')
          .send({ email: unrelatedUser.email, permission: 'VIEW' })
      ).status
    ).toBe(403);
    expect(
      (
        await userBAgent
          .post(`/api/documents/${adminGovernanceDocId}/revoke`)
          .set('X-Requested-With', 'TrustVault')
          .send({ targetUserId: userB.id })
      ).status
    ).toBe(403);
    expect(
      (await userBAgent.get(`/api/documents/${adminGovernanceDocId}/audit`)).status
    ).toBe(403);
    expect(
      (
        await userBAgent
          .delete(`/api/documents/${adminGovernanceDocId}`)
          .set('X-Requested-With', 'TrustVault')
      ).status
    ).toBe(403);

    // Unrelated user C is also rejected on share, revoke, and delete
    expect(
      (
        await unrelatedAgent
          .post(`/api/documents/${adminGovernanceDocId}/share`)
          .set('X-Requested-With', 'TrustVault')
          .send({ email: userB.email, permission: 'VIEW' })
      ).status
    ).toBe(403);
    expect(
      (
        await unrelatedAgent
          .post(`/api/documents/${adminGovernanceDocId}/revoke`)
          .set('X-Requested-With', 'TrustVault')
          .send({ targetUserId: userB.id })
      ).status
    ).toBe(403);
    expect(
      (
        await unrelatedAgent
          .delete(`/api/documents/${adminGovernanceDocId}`)
          .set('X-Requested-With', 'TrustVault')
      ).status
    ).toBe(403);

    // Standard adminUser before promotion is also blocked (403)
    expect(
      (
        await adminAgent
          .post(`/api/documents/${adminGovernanceDocId}/share`)
          .set('X-Requested-With', 'TrustVault')
          .send({ email: unrelatedUser.email, permission: 'VIEW' })
      ).status
    ).toBe(403);

    // Promote adminUser to ADMIN in PostgreSQL and verify explicit admin governance works
    await db
      .update(users)
      .set({ role: 'ADMIN' })
      .where(eq(users.id, adminUser.id));

    try {
      // Admin can share
      const adminShare = await adminAgent
        .post(`/api/documents/${adminGovernanceDocId}/share`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: unrelatedUser.email, permission: 'VIEW' });
      expect(adminShare.status).toBe(200);

      // Admin can revoke
      const adminRevoke = await adminAgent
        .post(`/api/documents/${adminGovernanceDocId}/revoke`)
        .set('X-Requested-With', 'TrustVault')
        .send({ targetUserId: unrelatedUser.id });
      expect(adminRevoke.status).toBe(200);

      // Admin can delete
      const adminDelete = await adminAgent
        .delete(`/api/documents/${adminGovernanceDocId}`)
        .set('X-Requested-With', 'TrustVault');
      expect(adminDelete.status).toBe(200);

      // Verify exact 1 SHARE, 1 REVOKE, and 1 DELETE audit entries by Admin
      expect(
        await countAudits({
          action: 'SHARE',
          documentId: adminGovernanceDocId,
          actorUserId: adminUser.id,
        })
      ).toBe(1);
      expect(
        await countAudits({
          action: 'REVOKE',
          documentId: adminGovernanceDocId,
          actorUserId: adminUser.id,
        })
      ).toBe(1);
      expect(
        await countAudits({
          action: 'DELETE',
          documentId: adminGovernanceDocId,
          actorUserId: adminUser.id,
        })
      ).toBe(1);
    } finally {
      // Immediately demote temporary test admin back to USER
      await db
        .update(users)
        .set({ role: 'USER' })
        .where(eq(users.id, adminUser.id));
    }
  });

  test('Scenario 10: Audit ledger has exact 1:1 entries for every successful event and passes SHA-256 hash chain verification', async () => {
    // Primary document exact audit breakdown:
    // 1 UPLOAD (owner), 1 SHARE (owner->B), 1 VIEW (B), 1 REVOKE (owner->B), 1 VIEW (owner), 1 DOWNLOAD (owner) = 6 total
    const primaryAudits = await db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.documentId, primaryDocId));

    const byAction = primaryAudits.reduce<Record<string, number>>((acc, row) => {
      acc[row.action] = (acc[row.action] || 0) + 1;
      return acc;
    }, {});

    expect(byAction).toEqual({
      UPLOAD: 1,
      SHARE: 1,
      VIEW: 2, // 1 by User B + 1 by Owner
      REVOKE: 1,
      DOWNLOAD: 1, // 1 by Owner (User B's blocked download logged 0)
    });
    expect(primaryAudits.length).toBe(6);

    // Owner login count: 1 from register + 1 from explicit login = 2
    expect(
      await countAudits({
        action: 'LOGIN',
        actorUserId: owner.id,
      })
    ).toBe(2);

    // Full database SHA-256 hash chain passes cryptographic verification
    const chain = await verifyFullAuditChain();
    expect(chain.valid).toBe(true);
    expect(chain.brokenAtIndex).toBeNull();
  });
});
