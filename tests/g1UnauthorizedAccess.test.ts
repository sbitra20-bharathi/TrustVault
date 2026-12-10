import 'dotenv/config';
import crypto from 'crypto';
import request from 'supertest';
import { and, asc, eq, gte, isNull, ne } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import { auditLogs, documents, permissions, sessions, users } from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import { SESSION_COOKIE_NAME } from '../src/server/middleware/auth.ts';
import { resetAllRateLimits } from '../src/server/middleware/rateLimit.ts';
import { generateSessionToken, hashSessionToken } from '../src/server/utils/crypto.ts';

const app = createApp();

describe('G1 — Unauthorized Document Access Verification (Sneha vs. Unshared Document)', () => {
  const suffix = `g1-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const password = 'VaultTestPassword123';

  const owner = {
    name: 'Document Owner',
    email: `owner.${suffix}@trustvault.test`,
    id: '',
  };

  const snehaTest = {
    name: 'Sneha Test Account',
    email: `sneha.${suffix}@trustvault.test`,
    id: '',
  };

  const ownerAgent = request.agent(app);
  const snehaAgent = request.agent(app);

  let privateDocId = '';
  let startSeq = 0;

  async function countDocumentAuditsForActor(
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
    return rows.length;
  }

  beforeAll(async () => {
    resetAllRateLimits();

    const latest = await db
      .select({ seq: auditLogs.sequenceNumber })
      .from(auditLogs)
      .orderBy(asc(auditLogs.sequenceNumber));
    startSeq = latest.length > 0 ? latest[latest.length - 1].seq + 1 : 1;

    const ownerReg = await ownerAgent
      .post('/api/auth/register')
      .set('X-Forwarded-For', '198.51.100.11')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: owner.name, email: owner.email, password });
    expect(ownerReg.status).toBe(201);
    owner.id = ownerReg.body.user.id;

    const snehaReg = await snehaAgent
      .post('/api/auth/register')
      .set('X-Forwarded-For', '198.51.100.12')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: snehaTest.name, email: snehaTest.email, password });
    expect(snehaReg.status).toBe(201);
    snehaTest.id = snehaReg.body.user.id;

    const pdfContent = Buffer.from(
      `%PDF-1.4\n% Private Owner Document Never Shared With Sneha (${suffix})\n%%EOF\n`,
      'utf8'
    );

    const uploadRes = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `Confidential Owner Document ${suffix}`)
      .field('description', 'Strictly private document never shared with Sneha')
      .attach('file', pdfContent, {
        filename: 'confidential-owner.pdf',
        contentType: 'application/pdf',
      });

    expect(uploadRes.status).toBe(201);
    privateDocId = uploadRes.body.document.id;
  });

  afterAll(async () => {
    if (privateDocId) {
      await ownerAgent
        .delete(`/api/documents/${privateDocId}`)
        .set('X-Requested-With', 'TrustVault');
    }
    resetAllRateLimits();
    await pool.end();
  });

  test('Authenticated Sneha does not see the unshared document in My Documents or Shared With Me', async () => {
    const mineRes = await snehaAgent.get('/api/documents/mine');
    expect(mineRes.status).toBe(200);
    expect(
      (mineRes.body.documents as Array<{ id: string }>).some((d) => d.id === privateDocId)
    ).toBe(false);

    const sharedRes = await snehaAgent.get('/api/documents/shared');
    expect(sharedRes.status).toBe(200);
    expect(
      (sharedRes.body.documents as Array<{ id: string }>).some((d) => d.id === privateDocId)
    ).toBe(false);
  });

  test('Direct View API access by document ID is rejected with HTTP 403/404 and leaks no file content', async () => {
    const viewRes = await snehaAgent.get(`/api/documents/${privateDocId}/view`);
    expect([403, 404]).toContain(viewRes.status);
    expect(viewRes.headers['content-type']).toMatch(/application\/json/i);
    expect(viewRes.text).not.toContain('%PDF-1.4');
    expect(viewRes.body.error).toBeTruthy();

    const headViewRes = await snehaAgent.head(`/api/documents/${privateDocId}/view`);
    expect([403, 404]).toContain(headViewRes.status);
  });

  test('Direct Download API access by document ID is rejected with HTTP 403/404 and leaks no file content', async () => {
    const downloadRes = await snehaAgent.get(`/api/documents/${privateDocId}/download`);
    expect([403, 404]).toContain(downloadRes.status);
    expect(downloadRes.headers['content-type']).toMatch(/application\/json/i);
    expect(downloadRes.text).not.toContain('%PDF-1.4');
    expect(downloadRes.body.error).toBeTruthy();
  });

  test('Direct metadata and owner-only APIs by document ID are rejected with HTTP 403/404 and create zero audit entries', async () => {
    const detailsRes = await snehaAgent.get(`/api/documents/${privateDocId}`);
    expect([403, 404]).toContain(detailsRes.status);

    const shareRes = await snehaAgent
      .post(`/api/documents/${privateDocId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: snehaTest.email, permission: 'DOWNLOAD' });
    expect([403, 404]).toContain(shareRes.status);

    const auditRes = await snehaAgent.get(`/api/documents/${privateDocId}/audit`);
    expect([403, 404]).toContain(auditRes.status);

    const deleteRes = await snehaAgent
      .delete(`/api/documents/${privateDocId}`)
      .set('X-Requested-With', 'TrustVault');
    expect([403, 404]).toContain(deleteRes.status);

    // Rejected attempts must never record VIEW/DOWNLOAD/SHARE/DELETE audit entries
    const sneakAudits = await countDocumentAuditsForActor(snehaTest.id, privateDocId);
    expect(sneakAudits).toBe(0);

    // Owner still retains full access to the document
    const ownerView = await ownerAgent.get(`/api/documents/${privateDocId}/view`);
    expect(ownerView.status).toBe(200);
    const ownerDownload = await ownerAgent.get(`/api/documents/${privateDocId}/download`);
    expect(ownerDownload.status).toBe(200);
  });

  test('Live Sneha account (sneha@gmail.com) is rejected with HTTP 403/404 on another user’s never-shared document via View and Download APIs', async () => {
    const [liveSneha] = await db
      .select({ id: users.id, email: users.email, name: users.name, role: users.role })
      .from(users)
      .where(eq(users.email, 'sneha@gmail.com'))
      .limit(1);

    // If running against a fresh database where sneha@gmail.com is not present, skip cleanly
    if (!liveSneha) {
      return;
    }

    // Find an active document owned by another user that has NEVER had any permission row for Sneha
    const otherDocs = await db
      .select({ id: documents.id, ownerId: documents.ownerId, title: documents.title })
      .from(documents)
      .where(and(ne(documents.ownerId, liveSneha.id), isNull(documents.deletedAt)));

    const snehaPerms = await db
      .select({ documentId: permissions.documentId })
      .from(permissions)
      .where(eq(permissions.userId, liveSneha.id));
    const everSharedIds = new Set(snehaPerms.map((p) => p.documentId));

    const neverSharedDoc = otherDocs.find((d) => !everSharedIds.has(d.id));
    expect(neverSharedDoc).toBeDefined();

    // Create a short-lived server-side session for Sneha's real account without altering her password or data
    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken);
    const [tempSession] = await db
      .insert(sessions)
      .values({
        tokenHash,
        userId: liveSneha.id,
        ipAddress: '127.0.0.1',
        userAgent: 'TrustVault-G1-Verification',
        expiresAt: new Date(Date.now() + 5 * 60 * 1000),
      })
      .returning({ id: sessions.id });

    try {
      const cookieHeader = `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`;

      // Confirm session genuinely authenticates as sneha@gmail.com
      const meRes = await request(app)
        .get('/api/auth/me')
        .set('Cookie', cookieHeader);
      expect(meRes.status).toBe(200);
      expect(meRes.body.user.email).toBe('sneha@gmail.com');

      const auditsBefore = await countDocumentAuditsForActor(
        liveSneha.id,
        neverSharedDoc!.id
      );

      // Direct View API attempt
      const viewRes = await request(app)
        .get(`/api/documents/${neverSharedDoc!.id}/view`)
        .set('Cookie', cookieHeader);
      expect([403, 404]).toContain(viewRes.status);
      expect(viewRes.headers['content-type']).toMatch(/application\/json/i);

      // Direct Download API attempt
      const downloadRes = await request(app)
        .get(`/api/documents/${neverSharedDoc!.id}/download`)
        .set('Cookie', cookieHeader);
      expect([403, 404]).toContain(downloadRes.status);
      expect(downloadRes.headers['content-type']).toMatch(/application\/json/i);

      // Direct Metadata API attempt
      const detailsRes = await request(app)
        .get(`/api/documents/${neverSharedDoc!.id}`)
        .set('Cookie', cookieHeader);
      expect([403, 404]).toContain(detailsRes.status);

      // Zero audit entries written for denied access
      const auditsAfter = await countDocumentAuditsForActor(
        liveSneha.id,
        neverSharedDoc!.id
      );
      expect(auditsAfter).toBe(auditsBefore);
    } finally {
      await db.delete(sessions).where(eq(sessions.id, tempSession.id));
    }
  });
});
