import 'dotenv/config';
import crypto from 'crypto';
import http from 'http';
import request from 'supertest';
import { and, asc, eq, gte } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import { auditLogs, permissions } from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import { resetAllRateLimits } from '../src/server/middleware/rateLimit.ts';

const app = createApp();

describe('G2 (Immediate Revocation) & G3 (VIEW / DOWNLOAD Permissions) Live Backend Verification', () => {
  const suffix = `g2g3-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const password = 'VaultTestPassword123';
  const docContent = Buffer.from(
    `%PDF-1.4\n% TrustVault G2 & G3 Verification Document (${suffix})\n%%EOF\n`
  );

  const owner = {
    name: 'G2G3 Owner',
    email: `owner.${suffix}@trustvault.test`,
    id: '',
  };

  const recipientA = {
    name: 'G2G3 Recipient A',
    email: `recipient-a.${suffix}@trustvault.test`,
    id: '',
  };

  const recipientB = {
    name: 'G2G3 Recipient B',
    email: `recipient-b.${suffix}@trustvault.test`,
    id: '',
  };

  const ownerAgent = request.agent(app);
  const recipientAAgent = request.agent(app);
  const recipientBAgent = request.agent(app);

  let docId = '';
  let startSeq = 0;

  async function countRecipientAction(
    actorUserId: string,
    documentId: string,
    action: string
  ): Promise<number> {
    const rows = await db
      .select({ id: auditLogs.id })
      .from(auditLogs)
      .where(
        and(
          gte(auditLogs.sequenceNumber, startSeq),
          eq(auditLogs.actorUserId, actorUserId),
          eq(auditLogs.documentId, documentId),
          eq(auditLogs.action, action)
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

    const regs = await Promise.all([
      ownerAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.61')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: owner.name, email: owner.email, password }),
      recipientAAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.62')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: recipientA.name, email: recipientA.email, password }),
      recipientBAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.63')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: recipientB.name, email: recipientB.email, password }),
    ]);

    for (const r of regs) {
      expect(r.status).toBe(201);
    }

    owner.id = regs[0].body.user.id;
    recipientA.id = regs[1].body.user.id;
    recipientB.id = regs[2].body.user.id;

    const uploadRes = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `G2/G3 Contract ${suffix}`)
      .field('description', 'Verification payload for G2 and G3 guarantees')
      .attach('file', docContent, {
        filename: 'g2g3-contract.pdf',
        contentType: 'application/pdf',
      });

    expect(uploadRes.status).toBe(201);
    docId = uploadRes.body.document.id;
  });

  afterAll(async () => {
    if (docId) {
      await ownerAgent
        .delete(`/api/documents/${docId}`)
        .set('X-Requested-With', 'TrustVault');
    }
    resetAllRateLimits();
    await pool.end();
  });

  test('G3: VIEW permission allows viewing with inline/no-store headers and strictly blocks download with HTTP 403', async () => {
    const shareRes = await ownerAgent
      .post(`/api/documents/${docId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: recipientA.email, permission: 'VIEW' });
    expect(shareRes.status).toBe(200);
    expect(shareRes.body.permission.permission).toBe('VIEW');

    // Shared listing reports VIEW permission
    const sharedList = await recipientAAgent.get('/api/documents/shared');
    expect(sharedList.status).toBe(200);
    const sharedEntry = (
      sharedList.body.documents as Array<{ id: string; permission: string }>
    ).find((d) => d.id === docId);
    expect(sharedEntry).toBeDefined();
    expect(sharedEntry?.permission).toBe('VIEW');

    // Document details reflect VIEW / canDownload=false
    const detailsRes = await recipientAAgent.get(`/api/documents/${docId}`);
    expect(detailsRes.status).toBe(200);
    expect(detailsRes.body.document.effectivePermission).toBe('VIEW');
    expect(detailsRes.body.document.canDownload).toBe(false);
    expect(detailsRes.body.document.isOwner).toBe(false);

    // View endpoint succeeds with inline disposition and no-store cache headers
    const viewRes = await recipientAAgent.get(`/api/documents/${docId}/view`);
    expect(viewRes.status).toBe(200);
    expect(viewRes.headers['content-disposition']).toMatch(/^inline;/);
    expect(viewRes.headers['cache-control']).toContain('no-store');
    expect(viewRes.headers['x-document-permission']).toBe('VIEW');
    expect(Buffer.compare(viewRes.body, docContent)).toBe(0);

    // Download endpoint MUST be blocked with HTTP 403
    const downloadRes = await recipientAAgent.get(`/api/documents/${docId}/download`);
    expect(downloadRes.status).toBe(403);
    expect(downloadRes.body.error).toMatch(/VIEW permission|not allow downloading/i);

    // Forged headers or query flags cannot bypass VIEW -> DOWNLOAD enforcement
    const spoofedDownload = await recipientAAgent
      .get(`/api/documents/${docId}/download?permission=DOWNLOAD&download=1`)
      .set('X-Document-Permission', 'DOWNLOAD');
    expect(spoofedDownload.status).toBe(403);

    // Zero DOWNLOAD audit entries were recorded for blocked download attempts
    expect(await countRecipientAction(recipientA.id, docId, 'DOWNLOAD')).toBe(0);
  });

  test('G3: Permission changes (VIEW -> DOWNLOAD -> VIEW) take effect immediately on the active session', async () => {
    // 1. Upgrade VIEW -> DOWNLOAD via PATCH /permissions/:targetUserId
    const upgradeRes = await ownerAgent
      .patch(`/api/documents/${docId}/permissions/${recipientA.id}`)
      .set('X-Requested-With', 'TrustVault')
      .send({ permission: 'DOWNLOAD' });
    expect(upgradeRes.status).toBe(200);
    expect(upgradeRes.body.permission.permission).toBe('DOWNLOAD');

    // Immediately allowed to view AND download using the same existing session
    const detailsAfterUpgrade = await recipientAAgent.get(`/api/documents/${docId}`);
    expect(detailsAfterUpgrade.status).toBe(200);
    expect(detailsAfterUpgrade.body.document.effectivePermission).toBe('DOWNLOAD');
    expect(detailsAfterUpgrade.body.document.canDownload).toBe(true);

    const viewAfterUpgrade = await recipientAAgent.get(`/api/documents/${docId}/view`);
    expect(viewAfterUpgrade.status).toBe(200);
    expect(viewAfterUpgrade.headers['x-document-permission']).toBe('DOWNLOAD');
    expect(Buffer.compare(viewAfterUpgrade.body, docContent)).toBe(0);

    const downloadAfterUpgrade = await recipientAAgent.get(
      `/api/documents/${docId}/download`
    );
    expect(downloadAfterUpgrade.status).toBe(200);
    expect(downloadAfterUpgrade.headers['content-disposition']).toMatch(/^attachment;/);
    expect(downloadAfterUpgrade.headers['cache-control']).toContain('no-store');
    expect(Buffer.compare(downloadAfterUpgrade.body, docContent)).toBe(0);

    expect(await countRecipientAction(recipientA.id, docId, 'DOWNLOAD')).toBe(1);

    // 2. Downgrade DOWNLOAD -> VIEW via PATCH /permissions/:targetUserId
    const downgradeRes = await ownerAgent
      .patch(`/api/documents/${docId}/permissions/${recipientA.id}`)
      .set('X-Requested-With', 'TrustVault')
      .send({ permission: 'VIEW' });
    expect(downgradeRes.status).toBe(200);
    expect(downgradeRes.body.permission.permission).toBe('VIEW');

    // Immediately blocked from downloading, while view remains permitted
    const blockedDownload = await recipientAAgent.get(`/api/documents/${docId}/download`);
    expect(blockedDownload.status).toBe(403);

    const viewAfterDowngrade = await recipientAAgent.get(`/api/documents/${docId}/view`);
    expect(viewAfterDowngrade.status).toBe(200);
    expect(viewAfterDowngrade.headers['x-document-permission']).toBe('VIEW');

    const detailsAfterDowngrade = await recipientAAgent.get(`/api/documents/${docId}`);
    expect(detailsAfterDowngrade.status).toBe(200);
    expect(detailsAfterDowngrade.body.document.effectivePermission).toBe('VIEW');
    expect(detailsAfterDowngrade.body.document.canDownload).toBe(false);

    // 3. Upgrade again via POST /share upsert path -> takes effect immediately
    const upsertUpgrade = await ownerAgent
      .post(`/api/documents/${docId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: recipientA.email, permission: 'DOWNLOAD' });
    expect(upsertUpgrade.status).toBe(200);
    expect(upsertUpgrade.body.permission.permission).toBe('DOWNLOAD');

    const immediateDownload = await recipientAAgent.get(
      `/api/documents/${docId}/download`
    );
    expect(immediateDownload.status).toBe(200);
    expect(Buffer.compare(immediateDownload.body, docContent)).toBe(0);
  });

  test('G2: After POST /revoke, recipient immediately loses View, Download, Details, and Shared-list access while owner retains full access', async () => {
    // Confirm recipient currently has active DOWNLOAD + VIEW access right before revocation
    expect((await recipientAAgent.get(`/api/documents/${docId}/view`)).status).toBe(200);
    expect((await recipientAAgent.get(`/api/documents/${docId}/download`)).status).toBe(
      200
    );

    // Owner revokes access via POST /api/documents/:id/revoke
    const revokeRes = await ownerAgent
      .post(`/api/documents/${docId}/revoke`)
      .set('X-Requested-With', 'TrustVault')
      .send({ targetUserId: recipientA.id });
    expect(revokeRes.status).toBe(200);
    expect(revokeRes.body.revokedUserId).toBe(recipientA.id);

    // Verify PostgreSQL record immediately carries revokedAt timestamp
    const [permRow] = await db
      .select()
      .from(permissions)
      .where(
        and(eq(permissions.documentId, docId), eq(permissions.userId, recipientA.id))
      )
      .limit(1);
    expect(permRow).toBeDefined();
    expect(permRow.revokedAt).not.toBeNull();

    // Immediately after revocation (same active session cookie, same previously working URLs):
    const [revokedView, revokedDownload, revokedDetails, revokedAudit, sharedAfter] =
      await Promise.all([
        recipientAAgent.get(`/api/documents/${docId}/view`),
        recipientAAgent.get(`/api/documents/${docId}/download`),
        recipientAAgent.get(`/api/documents/${docId}`),
        recipientAAgent.get(`/api/documents/${docId}/audit`),
        recipientAAgent.get('/api/documents/shared'),
      ]);

    expect(revokedView.status).toBe(403);
    expect(revokedDownload.status).toBe(403);
    expect(revokedDetails.status).toBe(403);
    expect(revokedAudit.status).toBe(403);
    expect(sharedAfter.status).toBe(200);
    expect(
      (sharedAfter.body.documents as Array<{ id: string }>).some((d) => d.id === docId)
    ).toBe(false);

    // Owner retains full access (mine listing, details, view, download)
    const ownerMine = await ownerAgent.get('/api/documents/mine');
    expect(ownerMine.status).toBe(200);
    const mineDoc = (
      ownerMine.body.documents as Array<{ id: string; activeShareCount: number }>
    ).find((d) => d.id === docId);
    expect(mineDoc).toBeDefined();
    expect(mineDoc?.activeShareCount).toBe(0);

    const ownerDetails = await ownerAgent.get(`/api/documents/${docId}`);
    expect(ownerDetails.status).toBe(200);
    expect(ownerDetails.body.document.isOwner).toBe(true);
    expect(ownerDetails.body.document.canDownload).toBe(true);
    expect(ownerDetails.body.document.effectivePermission).toBe('OWNER');

    const ownerView = await ownerAgent.get(`/api/documents/${docId}/view`);
    expect(ownerView.status).toBe(200);
    expect(Buffer.compare(ownerView.body, docContent)).toBe(0);

    const ownerDownload = await ownerAgent.get(`/api/documents/${docId}/download`);
    expect(ownerDownload.status).toBe(200);
    expect(ownerDownload.headers['content-disposition']).toMatch(/^attachment;/);
    expect(Buffer.compare(ownerDownload.body, docContent)).toBe(0);
  });

  test('G2 & G3: Re-sharing restores access immediately, DELETE /permissions/:targetUserId revokes only that recipient, and other recipients + owner retain access', async () => {
    // Re-share with Recipient A (VIEW) and share with Recipient B (DOWNLOAD)
    const reshareA = await ownerAgent
      .post(`/api/documents/${docId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: recipientA.email, permission: 'VIEW' });
    expect(reshareA.status).toBe(200);
    expect(reshareA.body.permission.revokedAt).toBeNull();

    const shareB = await ownerAgent
      .post(`/api/documents/${docId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: recipientB.email, permission: 'DOWNLOAD' });
    expect(shareB.status).toBe(200);

    // Recipient A immediately has VIEW (200) but NOT DOWNLOAD (403)
    expect((await recipientAAgent.get(`/api/documents/${docId}/view`)).status).toBe(200);
    expect((await recipientAAgent.get(`/api/documents/${docId}/download`)).status).toBe(
      403
    );

    // Recipient B immediately has both VIEW (200) and DOWNLOAD (200)
    expect((await recipientBAgent.get(`/api/documents/${docId}/view`)).status).toBe(200);
    expect((await recipientBAgent.get(`/api/documents/${docId}/download`)).status).toBe(
      200
    );

    // Revoke ONLY Recipient A via DELETE /api/documents/:id/permissions/:targetUserId
    const delRevoke = await ownerAgent
      .delete(`/api/documents/${docId}/permissions/${recipientA.id}`)
      .set('X-Requested-With', 'TrustVault');
    expect(delRevoke.status).toBe(200);

    // Recipient A immediately loses all access
    expect((await recipientAAgent.get(`/api/documents/${docId}/view`)).status).toBe(403);
    expect((await recipientAAgent.get(`/api/documents/${docId}/download`)).status).toBe(
      403
    );
    expect((await recipientAAgent.get(`/api/documents/${docId}`)).status).toBe(403);

    // Recipient B is unaffected and retains VIEW + DOWNLOAD
    expect((await recipientBAgent.get(`/api/documents/${docId}/view`)).status).toBe(200);
    expect((await recipientBAgent.get(`/api/documents/${docId}/download`)).status).toBe(
      200
    );

    // Owner is unaffected and retains full access
    expect((await ownerAgent.get(`/api/documents/${docId}/view`)).status).toBe(200);
    expect((await ownerAgent.get(`/api/documents/${docId}/download`)).status).toBe(200);
  });

  test('Live HTTP backend verification: real TCP HTTP requests enforce G3 (VIEW vs DOWNLOAD) and G2 (immediate revocation + owner retention)', async () => {
    // Prefer the already-running live dev server on port 3000; if unavailable, bind an ephemeral live HTTP server.
    let baseUrl = 'http://127.0.0.1:3000';
    let ephemeralServer: http.Server | null = null;

    try {
      const healthRes = await fetch(`${baseUrl}/api/health`);
      if (!healthRes.ok) {
        throw new Error(`Unexpected health status ${healthRes.status}`);
      }
    } catch {
      ephemeralServer = await new Promise<http.Server>((resolve) => {
        const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
      });
      const address = ephemeralServer.address();
      if (!address || typeof address === 'string') {
        throw new Error('Failed to bind ephemeral HTTP server');
      }
      baseUrl = `http://127.0.0.1:${address.port}`;
    }

    const liveOwnerAgent = request.agent(baseUrl);
    const liveRecipientAgent = request.agent(baseUrl);
    let liveDocId = '';

    try {
      // Login existing test accounts over live HTTP (unique XFF IPs avoid colliding with dev-server rate limits)
      const ownerLogin = await liveOwnerAgent
        .post('/api/auth/login')
        .set('X-Forwarded-For', `203.0.113.${(Date.now() % 200) + 10}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: owner.email, password });
      expect(ownerLogin.status).toBe(200);

      const recLogin = await liveRecipientAgent
        .post('/api/auth/login')
        .set('X-Forwarded-For', `203.0.113.${((Date.now() + 17) % 200) + 10}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: recipientA.email, password });
      expect(recLogin.status).toBe(200);

      const liveUpload = await liveOwnerAgent
        .post('/api/documents')
        .set('X-Requested-With', 'TrustVault')
        .field('title', `Live HTTP G2G3 ${suffix}`)
        .attach('file', docContent, {
          filename: 'live-http-g2g3.pdf',
          contentType: 'application/pdf',
        });
      expect(liveUpload.status).toBe(201);
      liveDocId = liveUpload.body.document.id;

      // 1. Grant VIEW -> View 200, Download 403
      expect(
        (
          await liveOwnerAgent
            .post(`/api/documents/${liveDocId}/share`)
            .set('X-Requested-With', 'TrustVault')
            .send({ email: recipientA.email, permission: 'VIEW' })
        ).status
      ).toBe(200);

      expect((await liveRecipientAgent.get(`/api/documents/${liveDocId}/view`)).status).toBe(
        200
      );
      expect(
        (await liveRecipientAgent.get(`/api/documents/${liveDocId}/download`)).status
      ).toBe(403);

      // 2. Upgrade to DOWNLOAD -> immediately View 200 and Download 200
      expect(
        (
          await liveOwnerAgent
            .patch(`/api/documents/${liveDocId}/permissions/${recipientA.id}`)
            .set('X-Requested-With', 'TrustVault')
            .send({ permission: 'DOWNLOAD' })
        ).status
      ).toBe(200);

      expect((await liveRecipientAgent.get(`/api/documents/${liveDocId}/view`)).status).toBe(
        200
      );
      expect(
        (await liveRecipientAgent.get(`/api/documents/${liveDocId}/download`)).status
      ).toBe(200);

      // 3. Revoke -> immediately View 403, Download 403, Details 403; Owner retains View 200 & Download 200
      expect(
        (
          await liveOwnerAgent
            .post(`/api/documents/${liveDocId}/revoke`)
            .set('X-Requested-With', 'TrustVault')
            .send({ targetUserId: recipientA.id })
        ).status
      ).toBe(200);

      expect((await liveRecipientAgent.get(`/api/documents/${liveDocId}/view`)).status).toBe(
        403
      );
      expect(
        (await liveRecipientAgent.get(`/api/documents/${liveDocId}/download`)).status
      ).toBe(403);
      expect((await liveRecipientAgent.get(`/api/documents/${liveDocId}`)).status).toBe(403);

      expect((await liveOwnerAgent.get(`/api/documents/${liveDocId}/view`)).status).toBe(200);
      expect(
        (await liveOwnerAgent.get(`/api/documents/${liveDocId}/download`)).status
      ).toBe(200);
    } finally {
      if (liveDocId) {
        await liveOwnerAgent
          .delete(`/api/documents/${liveDocId}`)
          .set('X-Requested-With', 'TrustVault');
      }
      if (ephemeralServer) {
        await new Promise<void>((resolve) => ephemeralServer!.close(() => resolve()));
      }
    }
  });
});
