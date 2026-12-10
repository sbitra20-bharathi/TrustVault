import 'dotenv/config';
import crypto from 'crypto';
import request from 'supertest';
import { asc, eq, gte } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import { auditLogs, documents, users } from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import { resetAllRateLimits } from '../src/server/middleware/rateLimit.ts';

const app = createApp();

function createValidOle2DocBuffer(bodyText: string): Buffer {
  // Standard 512-byte OLE2 Compound File Binary Format (CFBF) v3 header + payload sector
  const header = Buffer.alloc(512, 0x00);
  // 8-byte OLE2 magic signature: D0 CF 11 E0 A1 B1 1A E1
  Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).copy(header, 0);
  // Minor version 0x003E (offset 24..25)
  header[24] = 0x3e;
  header[25] = 0x00;
  // Major version 0x0003 (offset 26..27)
  header[26] = 0x03;
  header[27] = 0x00;
  // Little-endian byte-order marker 0xFFFE => FE FF (offset 28..29)
  header[28] = 0xfe;
  header[29] = 0xff;
  // Sector shift 0x0009 => 512-byte sectors (offset 30..31)
  header[30] = 0x09;
  header[31] = 0x00;

  const body = Buffer.alloc(512, 0x00);
  Buffer.from(bodyText, 'utf8').copy(body, 0);
  return Buffer.concat([header, body]);
}

describe('TrustVault Production Security Hardening (Rate Limiting, One-Time Admin Bootstrap, OLE2 .doc Validation)', () => {
  const suffix = `hard-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const password = 'HardenedPass123';
  const originalAdminSecret = process.env.ADMIN_SETUP_SECRET;

  const user1 = {
    name: 'Hardening User One',
    email: `hard1.${suffix}@trustvault.test`,
    password,
    id: '',
  };
  const user2 = {
    name: 'Hardening User Two',
    email: `hard2.${suffix}@trustvault.test`,
    password,
    id: '',
  };

  const agent1 = request.agent(app);
  const agent2 = request.agent(app);
  let startSeq = 0;
  let uploadedOle2DocId = '';
  let promotedAdminUserId = '';

  async function countAudits(filter: {
    action: string;
    actorUserId?: string;
    documentId?: string;
  }): Promise<number> {
    const rows = await db
      .select()
      .from(auditLogs)
      .where(gte(auditLogs.sequenceNumber, startSeq));

    return rows.filter((r) => {
      if (r.action !== filter.action) return false;
      if (filter.actorUserId && r.actorUserId !== filter.actorUserId) return false;
      if (filter.documentId && r.documentId !== filter.documentId) return false;
      return true;
    }).length;
  }

  beforeAll(async () => {
    resetAllRateLimits();

    const latest = await db
      .select({ seq: auditLogs.sequenceNumber })
      .from(auditLogs)
      .orderBy(asc(auditLogs.sequenceNumber));
    startSeq = latest.length > 0 ? latest[latest.length - 1].seq + 1 : 1;

    const r1 = await agent1
      .post('/api/auth/register')
      .set('X-Forwarded-For', '198.51.100.1')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: user1.name, email: user1.email, password: user1.password });
    expect(r1.status).toBe(201);
    user1.id = r1.body.user.id;

    const r2 = await agent2
      .post('/api/auth/register')
      .set('X-Forwarded-For', '198.51.100.2')
      .set('X-Requested-With', 'TrustVault')
      .send({ name: user2.name, email: user2.email, password: user2.password });
    expect(r2.status).toBe(201);
    user2.id = r2.body.user.id;
  });

  afterAll(async () => {
    // Restore original ADMIN_SETUP_SECRET env var
    if (originalAdminSecret === undefined) {
      delete process.env.ADMIN_SETUP_SECRET;
    } else {
      process.env.ADMIN_SETUP_SECRET = originalAdminSecret;
    }

    // Restore promoted test admin back to USER so live DB state remains clean
    if (promotedAdminUserId) {
      await db
        .update(users)
        .set({ role: 'USER' })
        .where(eq(users.id, promotedAdminUserId));
    }

    // Cleanup uploaded test .doc
    if (uploadedOle2DocId) {
      const [doc] = await db
        .select({ deletedAt: documents.deletedAt })
        .from(documents)
        .where(eq(documents.id, uploadedOle2DocId))
        .limit(1);
      if (doc && !doc.deletedAt) {
        await agent1
          .delete(`/api/documents/${uploadedOle2DocId}`)
          .set('X-Requested-With', 'TrustVault');
      }
    }

    resetAllRateLimits();
    await pool.end();
  });

  // =========================================================================
  // 1. RATE LIMITING — VALID LOGIN, FAILED LOGIN LIMITS, REGISTRATION LIMITS
  // =========================================================================
  describe('Auth Rate Limiting (IP-Based & Account-Based HTTP 429)', () => {
    beforeEach(() => {
      resetAllRateLimits();
    });

    test('Valid login succeeds, clears prior failed account attempts, and creates exactly 1 LOGIN audit entry', async () => {
      const before = await countAudits({ action: 'LOGIN', actorUserId: user1.id });

      // 2 failed attempts (below limit of 5)
      for (let i = 0; i < 2; i++) {
        const failRes = await request(app)
          .post('/api/auth/login')
          .set('X-Forwarded-For', '203.0.113.10')
          .set('X-Requested-With', 'TrustVault')
          .send({ email: user1.email, password: 'WrongPassword99' });
        expect(failRes.status).toBe(401);
      }

      // Valid login succeeds and resets the account failed-attempt counter
      const okRes = await agent1
        .post('/api/auth/login')
        .set('X-Forwarded-For', '203.0.113.10')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: user1.email, password: user1.password });
      expect(okRes.status).toBe(200);
      expect(okRes.headers['set-cookie']?.[0]).toMatch(/HttpOnly/i);
      expect(okRes.headers['x-ratelimit-limit']).toBeDefined();

      const after = await countAudits({ action: 'LOGIN', actorUserId: user1.id });
      expect(after).toBe(before + 1);
    });

    test('Account-based failed login rate limiting returns HTTP 429 even across rotating IP addresses', async () => {
      const before = await countAudits({ action: 'LOGIN', actorUserId: user1.id });

      // 5 failed attempts from 5 distinct IPs targeting the same account
      for (let i = 0; i < 5; i++) {
        const res = await request(app)
          .post('/api/auth/login')
          .set('X-Forwarded-For', `203.0.113.${20 + i}`)
          .set('X-Requested-With', 'TrustVault')
          .send({ email: user1.email, password: `BadPass${i}` });
        expect(res.status).toBe(401);
      }

      // 6th attempt from yet another IP is immediately blocked with 429
      const blocked = await request(app)
        .post('/api/auth/login')
        .set('X-Forwarded-For', '203.0.113.99')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: user1.email, password: user1.password });
      expect(blocked.status).toBe(429);
      expect(blocked.headers['retry-after']).toBeDefined();
      expect(blocked.body.error).toMatch(/too many failed login attempts/i);

      // No LOGIN audit entries created by failed or rate-limited attempts
      const after = await countAudits({ action: 'LOGIN', actorUserId: user1.id });
      expect(after).toBe(before);
    });

    test('IP-based login rate limiting returns HTTP 429 across distinct target accounts', async () => {
      const attackerIp = '203.0.113.55';

      // Default login IP limit is 20 attempts per window across distinct non-existent emails
      for (let i = 0; i < 20; i++) {
        const res = await request(app)
          .post('/api/auth/login')
          .set('X-Forwarded-For', attackerIp)
          .set('X-Requested-With', 'TrustVault')
          .send({
            email: `spray.${i}.${suffix}@trustvault.test`,
            password: 'SprayPassword1',
          });
        expect(res.status).toBe(401);
      }

      // 21st request from the same IP is rejected with 429
      const blocked = await request(app)
        .post('/api/auth/login')
        .set('X-Forwarded-For', attackerIp)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: user2.email, password: user2.password });
      expect(blocked.status).toBe(429);
      expect(blocked.headers['retry-after']).toBeDefined();
      expect(blocked.body.error).toMatch(/too many login attempts from this ip/i);
    });

    test('Registration rate limiting enforces both account-based and IP-based HTTP 429 limits', async () => {
      // A. Account-based registration limit (default max 3 per email even from rotating IPs)
      for (let i = 0; i < 3; i++) {
        const res = await request(app)
          .post('/api/auth/register')
          .set('X-Forwarded-For', `198.51.100.${50 + i}`)
          .set('X-Requested-With', 'TrustVault')
          .send({ name: 'Dup Probe', email: user1.email, password });
        expect(res.status).toBe(409);
      }

      const accountBlocked = await request(app)
        .post('/api/auth/register')
        .set('X-Forwarded-For', '198.51.100.99')
        .set('X-Requested-With', 'TrustVault')
        .send({ name: 'Dup Probe', email: user1.email, password });
      expect(accountBlocked.status).toBe(429);
      expect(accountBlocked.headers['retry-after']).toBeDefined();
      expect(accountBlocked.body.error).toMatch(/too many registration attempts/i);

      // B. IP-based registration limit (default max 10 per IP using invalid payloads so no extra DB rows are polluted)
      const regIp = '198.51.100.120';
      for (let i = 0; i < 10; i++) {
        const res = await request(app)
          .post('/api/auth/register')
          .set('X-Forwarded-For', regIp)
          .set('X-Requested-With', 'TrustVault')
          .send({
            name: 'A', // triggers 400 validation error after passing rate limiter
            email: `ipreg.${i}.${suffix}@trustvault.test`,
            password: 'short',
          });
        expect(res.status).toBe(400);
      }

      const ipBlocked = await request(app)
        .post('/api/auth/register')
        .set('X-Forwarded-For', regIp)
        .set('X-Requested-With', 'TrustVault')
        .send({
          name: 'Valid User',
          email: `ipreg.blocked.${suffix}@trustvault.test`,
          password,
        });
      expect(ipBlocked.status).toBe(429);
      expect(ipBlocked.headers['retry-after']).toBeDefined();
      expect(ipBlocked.body.error).toMatch(/too many registration attempts from this ip/i);
    });
  });

  // =========================================================================
  // 2. SECURE ONE-TIME INITIAL ADMINISTRATOR SETUP
  // =========================================================================
  describe('Secure One-Time Initial Administrator Bootstrap', () => {
    const strongSecret = `tv-admin-${crypto.randomBytes(24).toString('hex')}`;

    beforeEach(() => {
      resetAllRateLimits();
    });

    test('Blocks arbitrary first user from claiming ADMIN when ADMIN_SETUP_SECRET is unset or too weak', async () => {
      // Unset secret
      delete process.env.ADMIN_SETUP_SECRET;

      const statusUnset = await agent1.get('/api/admin/bootstrap-status');
      expect(statusUnset.status).toBe(200);
      expect(statusUnset.body.canClaimFirstAdmin).toBe(false);
      expect(statusUnset.body.secretConfigured).toBe(false);
      expect(statusUnset.body.requiresSecret).toBe(true);

      const claimUnset = await agent1
        .post('/api/admin/bootstrap')
        .set('X-Forwarded-For', '203.0.113.150')
        .set('X-Requested-With', 'TrustVault')
        .send({});
      expect(claimUnset.status).toBe(403);

      // Weak secret (< 16 characters) is also rejected
      process.env.ADMIN_SETUP_SECRET = 'short-secret';
      const claimWeak = await agent1
        .post('/api/admin/bootstrap')
        .set('X-Forwarded-For', '203.0.113.151')
        .set('X-Requested-With', 'TrustVault')
        .send({ secret: 'short-secret' });
      expect(claimWeak.status).toBe(403);

      // User 1 remains standard USER and cannot access admin routes
      const overviewAttempt = await agent1.get('/api/admin/overview');
      expect(overviewAttempt.status).toBe(403);
    });

    test('Rejects missing/wrong secrets, never exposes ADMIN_SETUP_SECRET, and enforces strict one-time admin bootstrap', async () => {
      process.env.ADMIN_SETUP_SECRET = strongSecret;

      // Status endpoint confirms setup is available without ever exposing the secret
      const statusBefore = await agent1.get('/api/admin/bootstrap-status');
      expect(statusBefore.status).toBe(200);
      expect(statusBefore.body.secretConfigured).toBe(true);
      expect(statusBefore.body.requiresSecret).toBe(true);
      expect(JSON.stringify(statusBefore.body)).not.toContain(strongSecret);

      // Missing secret -> 403
      const missingRes = await agent1
        .post('/api/admin/bootstrap')
        .set('X-Forwarded-For', '203.0.113.160')
        .set('X-Requested-With', 'TrustVault')
        .send({});
      expect(missingRes.status).toBe(403);
      expect(JSON.stringify(missingRes.body)).not.toContain(strongSecret);

      // Wrong secret -> 403
      const wrongRes = await agent1
        .post('/api/admin/bootstrap')
        .set('X-Forwarded-For', '203.0.113.161')
        .set('X-Requested-With', 'TrustVault')
        .send({ secret: 'completely-wrong-admin-secret-value-12345' });
      expect(wrongRes.status).toBe(403);
      expect(JSON.stringify(wrongRes.body)).not.toContain(strongSecret);

      // Rate-limit brute-force protection on /api/admin/bootstrap
      const bruteIp = '203.0.113.162';
      for (let i = 0; i < 5; i++) {
        const res = await agent1
          .post('/api/admin/bootstrap')
          .set('X-Forwarded-For', bruteIp)
          .set('X-Requested-With', 'TrustVault')
          .send({ secret: `wrong-guess-${i}-00000000000000` });
        expect(res.status).toBe(403);
      }
      const bruteLimited = await agent1
        .post('/api/admin/bootstrap')
        .set('X-Forwarded-For', bruteIp)
        .set('X-Requested-With', 'TrustVault')
        .send({ secret: strongSecret });
      expect(bruteLimited.status).toBe(429);

      // Authorized first-time setup with exact configured secret succeeds
      // Check if an existing admin already exists in live DB before claiming
      const existingAdmins = await db
        .select({ id: users.id })
        .from(users)
        .where(eq(users.role, 'ADMIN'));

      if (existingAdmins.length === 0) {
        const authorizedRes = await agent1
          .post('/api/admin/bootstrap')
          .set('X-Forwarded-For', '203.0.113.165')
          .set('X-Requested-With', 'TrustVault')
          .send({ secret: strongSecret });
        expect(authorizedRes.status).toBe(200);
        expect(authorizedRes.body.user.role).toBe('ADMIN');
        promotedAdminUserId = user1.id;

        try {
          // Promoted admin can now access /api/admin/overview
          const overviewRes = await agent1.get('/api/admin/overview');
          expect(overviewRes.status).toBe(200);

          // Bootstrap status now permanently reports locked
          const statusAfter = await agent2.get('/api/admin/bootstrap-status');
          expect(statusAfter.status).toBe(200);
          expect(statusAfter.body.hasAdmin).toBe(true);
          expect(statusAfter.body.canClaimFirstAdmin).toBe(false);

          // ONE-TIME ONLY: User 2 submitting the EXACT SAME valid secret is permanently blocked (403)
          const secondClaim = await agent2
            .post('/api/admin/bootstrap')
            .set('X-Forwarded-For', '203.0.113.166')
            .set('X-Requested-With', 'TrustVault')
            .send({ secret: strongSecret });
          expect(secondClaim.status).toBe(403);
          expect(secondClaim.body.error).toMatch(/permanently locked|already been completed/i);

          // User 2 remains standard USER
          const user2Overview = await agent2.get('/api/admin/overview');
          expect(user2Overview.status).toBe(403);
        } finally {
          // Immediately demote temporary test admin back to USER
          await db
            .update(users)
            .set({ role: 'USER' })
            .where(eq(users.id, user1.id));
          promotedAdminUserId = '';
        }
      }
    });
  });

  // =========================================================================
  // 3. STRICT OLE2 FILE SIGNATURE VALIDATION FOR LEGACY .DOC UPLOADS
  // =========================================================================
  describe('Strict OLE2 .doc File Signature Validation', () => {
    test('Accepts a genuine OLE2 Compound File Binary (.doc) document and streams it cleanly', async () => {
      const ole2Bytes = createValidOle2DocBuffer(
        `TrustVault Valid OLE2 Legacy Document Body [${suffix}]`
      );

      const uploadRes = await agent1
        .post('/api/documents')
        .set('X-Requested-With', 'TrustVault')
        .field('title', `Valid Legacy Word Doc ${suffix}`)
        .attach('file', ole2Bytes, {
          filename: 'contract-legacy.doc',
          contentType: 'application/msword',
        });

      expect(uploadRes.status).toBe(201);
      expect(uploadRes.body.document.extension).toBe('.doc');
      uploadedOle2DocId = uploadRes.body.document.id;

      const viewRes = await agent1
        .get(`/api/documents/${uploadedOle2DocId}/view`)
        .buffer(true)
        .parse((res, cb) => {
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => cb(null, Buffer.concat(chunks)));
        });
      expect(viewRes.status).toBe(200);
      expect(Buffer.compare(viewRes.body as Buffer, ole2Bytes)).toBe(0);
    });

    test('Rejects spoofed, truncated, script, and executable files disguised with a .doc extension', async () => {
      const invalidCases: Array<{ name: string; buffer: Buffer }> = [
        {
          name: 'plain-text-as-doc.doc',
          buffer: Buffer.from('Just plain text pretending to be a Word .doc file'.repeat(20), 'utf8'),
        },
        {
          name: 'windows-exe-as-doc.doc',
          buffer: Buffer.concat([Buffer.from('MZ\x90\x00'), Buffer.alloc(600, 0x41)]),
        },
        {
          name: 'linux-elf-as-doc.doc',
          buffer: Buffer.concat([
            Buffer.from([0x7f, 0x45, 0x4c, 0x46]),
            Buffer.alloc(600, 0x00),
          ]),
        },
        {
          name: 'macho-binary-as-doc.doc',
          buffer: Buffer.concat([
            Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
            Buffer.alloc(600, 0x00),
          ]),
        },
        {
          name: 'shell-script-as-doc.doc',
          buffer: Buffer.from('#!/bin/sh\necho pwned\n'.padEnd(600, ' '), 'utf8'),
        },
        {
          name: 'zip-archive-as-doc.doc',
          buffer: Buffer.concat([Buffer.from('PK\x03\x04'), Buffer.alloc(600, 0x00)]),
        },
        {
          name: 'pdf-renamed-as-doc.doc',
          buffer: Buffer.from('%PDF-1.4\n%%EOF\n'.padEnd(600, ' '), 'utf8'),
        },
        {
          name: 'truncated-ole2-header.doc',
          buffer: Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
        },
        {
          name: 'corrupted-ole2-byte-order.doc',
          buffer: (() => {
            const bad = createValidOle2DocBuffer('Bad byte order');
            bad[28] = 0x00;
            bad[29] = 0x00;
            return bad;
          })(),
        },
      ];

      for (const sample of invalidCases) {
        const res = await agent1
          .post('/api/documents')
          .set('X-Requested-With', 'TrustVault')
          .field('title', sample.name)
          .attach('file', sample.buffer, {
            filename: sample.name,
            contentType: 'application/msword',
          });
        expect(res.status).toBe(400);
      }
    });
  });
});
