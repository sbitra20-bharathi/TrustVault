import 'dotenv/config';
import crypto from 'crypto';
import request from 'supertest';
import { and, asc, eq, isNotNull, lt } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import { auditLogs, users } from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import { resetAllRateLimits } from '../src/server/middleware/rateLimit.ts';
import {
  verifyAuditChainEntries,
  verifyFullAuditChain,
} from '../src/server/services/auditService.ts';

const app = createApp();

describe('G5 — Tamper-Evident Append-Only Audit Trail Verification', () => {
  const suffix = `g5-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const password = 'VaultTestPassword123';

  const owner = {
    name: 'G5 Owner',
    email: `owner.${suffix}@trustvault.test`,
    id: '',
  };

  const recipient = {
    name: 'G5 Recipient',
    email: `recipient.${suffix}@trustvault.test`,
    id: '',
  };

  const outsider = {
    name: 'G5 Outsider',
    email: `outsider.${suffix}@trustvault.test`,
    id: '',
  };

  const adminUser = {
    name: 'G5 Admin',
    email: `admin.${suffix}@trustvault.test`,
    id: '',
  };

  const ownerAgent = request.agent(app);
  const recipientAgent = request.agent(app);
  const outsiderAgent = request.agent(app);
  const adminAgent = request.agent(app);

  let docId = '';
  let startSeq = 0;

  async function getDocAudits() {
    return db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.documentId, docId))
      .orderBy(asc(auditLogs.sequenceNumber));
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
        .set('X-Forwarded-For', '198.51.100.41')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: owner.name, email: owner.email, password }),
      recipientAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.42')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: recipient.name, email: recipient.email, password }),
      outsiderAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.43')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: outsider.name, email: outsider.email, password }),
      adminAgent
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.44')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: adminUser.name, email: adminUser.email, password }),
    ]);

    for (const r of regs) {
      expect(r.status).toBe(201);
    }

    owner.id = regs[0].body.user.id;
    recipient.id = regs[1].body.user.id;
    outsider.id = regs[2].body.user.id;
    adminUser.id = regs[3].body.user.id;

    // Temporarily elevate the isolated test admin user (restored to USER in afterAll)
    await db
      .update(users)
      .set({ role: 'ADMIN' })
      .where(eq(users.id, adminUser.id));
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

  test('Requirement 3: Each document action (UPLOAD, SHARE, VIEW, DOWNLOAD, REVOKE) creates exactly one audit entry, and denied actions create zero', async () => {
    // 1. UPLOAD -> +1 UPLOAD
    const uploadRes = await ownerAgent
      .post('/api/documents')
      .set('X-Requested-With', 'TrustVault')
      .field('title', `G5 Audit Document ${suffix}`)
      .attach('file', Buffer.from(`%PDF-1.4\n% G5 Audit Test (${suffix})\n%%EOF\n`), {
        filename: 'g5-audit.pdf',
        contentType: 'application/pdf',
      });
    expect(uploadRes.status).toBe(201);
    docId = uploadRes.body.document.id;

    let entries = await getDocAudits();
    expect(entries.map((e) => e.action)).toEqual(['UPLOAD']);

    // 2. SHARE (VIEW) -> +1 SHARE
    const shareRes = await ownerAgent
      .post(`/api/documents/${docId}/share`)
      .set('X-Requested-With', 'TrustVault')
      .send({ email: recipient.email, permission: 'VIEW' });
    expect(shareRes.status).toBe(200);

    entries = await getDocAudits();
    expect(entries.map((e) => e.action)).toEqual(['UPLOAD', 'SHARE']);
    expect(entries[1].targetUserId).toBe(recipient.id);

    // Metadata GET and HEAD /view (rejected with 405) must NOT inflate VIEW count
    expect((await recipientAgent.get(`/api/documents/${docId}`)).status).toBe(200);
    expect((await recipientAgent.head(`/api/documents/${docId}/view`)).status).toBe(405);
    entries = await getDocAudits();
    expect(entries.map((e) => e.action)).toEqual(['UPLOAD', 'SHARE']);

    // 3. VIEW -> +1 VIEW
    const viewRes = await recipientAgent.get(`/api/documents/${docId}/view`);
    expect(viewRes.status).toBe(200);

    entries = await getDocAudits();
    expect(entries.map((e) => e.action)).toEqual(['UPLOAD', 'SHARE', 'VIEW']);
    expect(entries[2].actorUserId).toBe(recipient.id);

    // Denied DOWNLOAD while on VIEW permission -> +0 entries
    const deniedDownload = await recipientAgent.get(`/api/documents/${docId}/download`);
    expect(deniedDownload.status).toBe(403);
    entries = await getDocAudits();
    expect(entries.map((e) => e.action)).toEqual(['UPLOAD', 'SHARE', 'VIEW']);

    // 4. Upgrade to DOWNLOAD -> +1 SHARE, then DOWNLOAD -> +1 DOWNLOAD
    const upgradeRes = await ownerAgent
      .patch(`/api/documents/${docId}/permissions/${recipient.id}`)
      .set('X-Requested-With', 'TrustVault')
      .send({ permission: 'DOWNLOAD' });
    expect(upgradeRes.status).toBe(200);

    const downloadRes = await recipientAgent.get(`/api/documents/${docId}/download`);
    expect(downloadRes.status).toBe(200);

    entries = await getDocAudits();
    expect(entries.map((e) => e.action)).toEqual([
      'UPLOAD',
      'SHARE',
      'VIEW',
      'SHARE',
      'DOWNLOAD',
    ]);
    expect(entries[4].actorUserId).toBe(recipient.id);

    // 5. REVOKE -> +1 REVOKE
    const revokeRes = await ownerAgent
      .post(`/api/documents/${docId}/revoke`)
      .set('X-Requested-With', 'TrustVault')
      .send({ targetUserId: recipient.id });
    expect(revokeRes.status).toBe(200);

    entries = await getDocAudits();
    expect(entries.map((e) => e.action)).toEqual([
      'UPLOAD',
      'SHARE',
      'VIEW',
      'SHARE',
      'DOWNLOAD',
      'REVOKE',
    ]);
    expect(entries[5].targetUserId).toBe(recipient.id);

    // Denied post-revocation VIEW -> +0 entries
    expect((await recipientAgent.get(`/api/documents/${docId}/view`)).status).toBe(403);
    entries = await getDocAudits();
    expect(entries.length).toBe(6);
  });

  test('Requirements 1 & 2: Audit logs are append-only; neither users nor admins can clear, hide, modify, or delete entries via direct APIs or PostgreSQL SQL', async () => {
    const entries = await getDocAudits();
    expect(entries.length).toBeGreaterThan(0);
    const targetEntry = entries[0];

    // A. Direct API mutation, clear, and obsolete endpoint attempts by outsider, recipient, owner, AND admin must all fail
    for (const agent of [outsiderAgent, recipientAgent, ownerAgent, adminAgent]) {
      const clearRes = await agent
        .post('/api/audit/clear')
        .set('X-Requested-With', 'TrustVault')
        .send({ confirmed: true, reason: 'Attempt to clear audit trail' });
      expect(clearRes.status).toBe(404);

      const legacySecurityEventsRes = await agent.get('/api/audit/security-events');
      expect(legacySecurityEventsRes.status).toBe(404);

      const putRes = await agent
        .put(`/api/audit/${targetEntry.id}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ action: 'LOGIN' });
      expect([403, 404, 405]).toContain(putRes.status);

      const patchRes = await agent
        .patch(`/api/audit/${targetEntry.id}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ metadata: { tampered: true } });
      expect([403, 404, 405]).toContain(patchRes.status);

      const delRes = await agent
        .delete(`/api/audit/${targetEntry.id}`)
        .set('X-Requested-With', 'TrustVault');
      expect([403, 404, 405]).toContain(delRes.status);

      const delRootRes = await agent
        .delete('/api/audit')
        .set('X-Requested-With', 'TrustVault');
      expect([403, 404, 405]).toContain(delRootRes.status);

      const delDocAuditRes = await agent
        .delete(`/api/documents/${docId}/audit`)
        .set('X-Requested-With', 'TrustVault');
      expect([403, 404, 405]).toContain(delDocAuditRes.status);
    }

    // B. Direct PostgreSQL UPDATE, DELETE, and TRUNCATE are strictly blocked by database immutability triggers
    await expect(
      pool.query('UPDATE audit_logs SET action = $1 WHERE id = $2', [
        'LOGIN',
        targetEntry.id,
      ])
    ).rejects.toThrow(/append-only|cannot be modified or deleted/i);

    await expect(
      pool.query('DELETE FROM audit_logs WHERE id = $1', [targetEntry.id])
    ).rejects.toThrow(/append-only|cannot be modified or deleted/i);

    await expect(
      pool.query('TRUNCATE TABLE audit_logs')
    ).rejects.toThrow(/append-only|cannot be modified or deleted|prohibited|permission denied/i);

    // Confirm both BEFORE UPDATE/DELETE and BEFORE TRUNCATE triggers are actively installed in PostgreSQL
    const triggerCheck = await pool.query<{ tgname: string }>(
      `SELECT t.tgname
       FROM pg_trigger t
       JOIN pg_class c ON c.oid = t.tgrelid
       WHERE c.relname = 'audit_logs'
         AND NOT t.tgisinternal
         AND t.tgenabled <> 'D'`
    );
    const triggerNames = triggerCheck.rows.map((r) => r.tgname);
    expect(triggerNames).toEqual(
      expect.arrayContaining([
        'trg_audit_logs_no_update_delete',
        'trg_audit_logs_no_truncate',
      ])
    );

    // Confirm entry remains intact in PostgreSQL
    const [afterEntry] = await db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.id, targetEntry.id))
      .limit(1);
    expect(afterEntry).toBeDefined();
    expect(afterEntry.action).toBe(targetEntry.action);
    expect(afterEntry.currentHash).toBe(targetEntry.currentHash);
  });

  test('Requirement 5: Owner and authorized Admin can view appropriate audit logs; unauthorized users are blocked', async () => {
    // 1. Unauthenticated caller -> 401
    expect((await request(app).get('/api/audit')).status).toBe(401);
    expect((await request(app).get('/api/audit/verify')).status).toBe(401);
    expect((await request(app).get(`/api/documents/${docId}/audit`)).status).toBe(401);

    // 2. Owner can view full document audit trail via both endpoints
    const ownerDocAudit = await ownerAgent.get(`/api/documents/${docId}/audit`);
    expect(ownerDocAudit.status).toBe(200);
    expect((ownerDocAudit.body.logs as Array<{ action: string }>).length).toBe(6);

    const ownerFilteredAudit = await ownerAgent.get(`/api/audit?documentId=${docId}`);
    expect(ownerFilteredAudit.status).toBe(200);
    expect(ownerFilteredAudit.body.scope).toBe('USER_AND_OWNED_DOCUMENTS');
    expect((ownerFilteredAudit.body.logs as Array<{ action: string }>).length).toBe(6);

    // 3. Authorized Admin can view system-wide audit logs and historical records permanently
    const adminSystemAudit = await adminAgent.get('/api/audit');
    expect(adminSystemAudit.status).toBe(200);
    expect(adminSystemAudit.body.scope).toBe('SYSTEM');
    expect(
      (adminSystemAudit.body.logs as Array<{ documentId: string | null }>).some(
        (l) => l.documentId === docId
      )
    ).toBe(true);

    // Pre-existing historical audit records remain permanently visible via GET /api/audit
    const [earliestHistoricalDocLog] = await db
      .select({
        id: auditLogs.id,
        documentId: auditLogs.documentId,
        sequenceNumber: auditLogs.sequenceNumber,
      })
      .from(auditLogs)
      .where(
        and(
          lt(auditLogs.sequenceNumber, startSeq),
          isNotNull(auditLogs.documentId)
        )
      )
      .orderBy(asc(auditLogs.sequenceNumber))
      .limit(1);

    if (earliestHistoricalDocLog && earliestHistoricalDocLog.documentId) {
      const historicalAuditRes = await adminAgent.get(
        `/api/audit?documentId=${earliestHistoricalDocLog.documentId}`
      );
      expect(historicalAuditRes.status).toBe(200);
      expect(
        (historicalAuditRes.body.logs as Array<{ id: string }>).some(
          (l) => l.id === earliestHistoricalDocLog.id
        )
      ).toBe(true);
    }

    const adminDocAudit = await adminAgent.get(`/api/documents/${docId}/audit`);
    expect(adminDocAudit.status).toBe(200);
    expect((adminDocAudit.body.logs as Array<{ action: string }>).length).toBe(6);

    const adminFilteredAudit = await adminAgent.get(`/api/audit?documentId=${docId}`);
    expect(adminFilteredAudit.status).toBe(200);
    expect((adminFilteredAudit.body.logs as Array<{ action: string }>).length).toBe(6);

    // 4. Unauthorized non-owners (outsider and former recipient) cannot read owner's document audit trail
    expect((await outsiderAgent.get(`/api/documents/${docId}/audit`)).status).toBe(403);
    expect((await outsiderAgent.get(`/api/audit?documentId=${docId}`)).status).toBe(403);
    expect((await recipientAgent.get(`/api/documents/${docId}/audit`)).status).toBe(403);
    expect((await recipientAgent.get(`/api/audit?documentId=${docId}`)).status).toBe(403);

    // Outsider's general /api/audit never leaks entries from owner's document
    const outsiderAudit = await outsiderAgent.get('/api/audit');
    expect(outsiderAudit.status).toBe(200);
    expect(outsiderAudit.body.scope).toBe('USER_AND_OWNED_DOCUMENTS');
    expect(
      (outsiderAudit.body.logs as Array<{ documentId: string | null }>).some(
        (l) => l.documentId === docId
      )
    ).toBe(false);
  });

  test('Requirement 4: Hash-chain verification passes on the live ledger and detects payload tampering, link tampering, deletion, and reordering', async () => {
    // 1. Live chain verification via both API and service passes cleanly
    const apiVerifyRes = await adminAgent.get('/api/audit/verify');
    expect(apiVerifyRes.status).toBe(200);
    expect(apiVerifyRes.body.verification.valid).toBe(true);
    expect(apiVerifyRes.body.verification.brokenAtIndex).toBeNull();
    expect(apiVerifyRes.body.verification.totalChecked).toBeGreaterThanOrEqual(6);

    const serviceVerify = await verifyFullAuditChain();
    expect(serviceVerify.valid).toBe(true);

    // Load real persisted entries for in-memory tampering simulation (never corrupts real DB)
    const realEntries = await db
      .select()
      .from(auditLogs)
      .orderBy(asc(auditLogs.sequenceNumber));
    expect(realEntries.length).toBeGreaterThanOrEqual(6);
    const targetIdx = realEntries.findIndex((e) => e.sequenceNumber >= startSeq);
    expect(targetIdx).toBeGreaterThanOrEqual(0);

    // 2. Detect payload tampering (modifying action or metadata)
    const tamperedPayload = realEntries.map((entry, idx) =>
      idx === targetIdx
        ? { ...entry, action: entry.action === 'VIEW' ? 'DOWNLOAD' : 'VIEW' }
        : entry
    );
    const payloadCheck = verifyAuditChainEntries(tamperedPayload);
    expect(payloadCheck.valid).toBe(false);
    expect(payloadCheck.brokenAtIndex).toBe(targetIdx);
    expect(payloadCheck.reason).toMatch(/tampered payload/i);

    // 3. Detect metadata tampering
    const tamperedMeta = realEntries.map((entry, idx) =>
      idx === targetIdx
        ? { ...entry, metadata: { ...(entry.metadata as Record<string, unknown>), forged: true } }
        : entry
    );
    const metaCheck = verifyAuditChainEntries(tamperedMeta);
    expect(metaCheck.valid).toBe(false);
    expect(metaCheck.brokenAtIndex).toBe(targetIdx);
    expect(metaCheck.reason).toMatch(/tampered payload/i);

    // 4. Detect broken chain link (altered previousHash)
    const tamperedLink = realEntries.map((entry, idx) =>
      idx === targetIdx
        ? { ...entry, previousHash: 'f'.repeat(64) }
        : entry
    );
    const linkCheck = verifyAuditChainEntries(tamperedLink);
    expect(linkCheck.valid).toBe(false);
    expect(linkCheck.brokenAtIndex).toBe(targetIdx);
    expect(linkCheck.reason).toMatch(/broken chain link/i);

    // 5. Detect missing/deleted middle entry
    const deletedMiddle = realEntries.filter((_, idx) => idx !== targetIdx);
    const deleteCheck = verifyAuditChainEntries(deletedMiddle);
    expect(deleteCheck.valid).toBe(false);
    expect(deleteCheck.brokenAtIndex).toBe(targetIdx);
    expect(deleteCheck.reason).toMatch(/broken chain link/i);

    // 6. Detect reordered entries
    if (targetIdx + 1 < realEntries.length) {
      const reordered = [...realEntries];
      [reordered[targetIdx], reordered[targetIdx + 1]] = [
        reordered[targetIdx + 1],
        reordered[targetIdx],
      ];
      const reorderCheck = verifyAuditChainEntries(reordered);
      expect(reorderCheck.valid).toBe(false);
    }

    // Cleanup test document and confirm DELETE creates exactly 1 DELETE entry while retaining history
    const delDocRes = await ownerAgent
      .delete(`/api/documents/${docId}`)
      .set('X-Requested-With', 'TrustVault');
    expect(delDocRes.status).toBe(200);

    const finalEntries = await getDocAudits();
    expect(finalEntries.map((e) => e.action)).toEqual([
      'UPLOAD',
      'SHARE',
      'VIEW',
      'SHARE',
      'DOWNLOAD',
      'REVOKE',
      'DELETE',
    ]);

    const finalVerify = await verifyFullAuditChain();
    expect(finalVerify.valid).toBe(true);
  });
});
