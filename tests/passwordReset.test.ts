import 'dotenv/config';
import crypto from 'crypto';
import nodemailer, { type Transporter } from 'nodemailer';
import request from 'supertest';
import { asc, desc, eq, gte } from 'drizzle-orm';
import { db, pool } from '../src/db/index.ts';
import { auditLogs, passwordResetTokens, users } from '../src/db/schema.ts';
import { createApp } from '../src/server/app.ts';
import { setRecoveryTokenVerifierForTesting } from '../src/server/controllers/authController.ts';
import { resetAllRateLimits } from '../src/server/middleware/rateLimit.ts';
import {
  isEmailServiceConfigured,
  resolveEmailConfig,
  setEmailTransportForTesting,
} from '../src/server/services/emailService.ts';
import { hashSessionToken, verifyPassword } from '../src/server/utils/crypto.ts';

const app = createApp();

interface CapturedMessage {
  to: string;
  subject: string;
  text: string;
  html: string;
}

function createCapturingTransport(captured: CapturedMessage[]): Transporter {
  const base = nodemailer.createTransport({ jsonTransport: true });
  return {
    sendMail: async (mailOptions) => {
      const info = await base.sendMail(mailOptions);
      const parsed = JSON.parse(String(info.message)) as {
        to?: { address: string }[];
        subject?: string;
        text?: string;
        html?: string;
      };
      captured.push({
        to: parsed.to?.[0]?.address || String(mailOptions.to || ''),
        subject: parsed.subject || String(mailOptions.subject || ''),
        text: parsed.text || String(mailOptions.text || ''),
        html: parsed.html || String(mailOptions.html || ''),
      });
      return info;
    },
  } as Transporter;
}

function extractOtpFromEmail(text: string): string {
  const match = text.match(/\b(\d{6})\b/);
  if (!match?.[1]) {
    throw new Error('No 6-digit OTP code found in email body.');
  }
  return match[1];
}

describe('TrustVault OTP-Based Forgot Password Flow', () => {
  const suffix = `pwdotp-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const initialPassword = 'InitialPass123';
  const updatedPassword = 'UpdatedVaultPass456';
  const userEmail = `otpuser.${suffix}@trustvault.test`;
  const userName = 'OTP Reset User';

  const savedEnv = {
    GMAIL_USER: process.env.GMAIL_USER,
    GMAIL_APP_PASSWORD: process.env.GMAIL_APP_PASSWORD,
    GMAIL_FROM: process.env.GMAIL_FROM,
    SMTP_HOST: process.env.SMTP_HOST,
    SMTP_PORT: process.env.SMTP_PORT,
    SMTP_USER: process.env.SMTP_USER,
    SMTP_PASS: process.env.SMTP_PASS,
    SMTP_FROM: process.env.SMTP_FROM,
  };

  const userAgent = request.agent(app);
  let userId = '';
  let startSeq = 0;

  async function countLoginAudits(): Promise<number> {
    const rows = await db
      .select()
      .from(auditLogs)
      .where(gte(auditLogs.sequenceNumber, startSeq));
    return rows.filter((r) => r.action === 'LOGIN' && r.actorUserId === userId).length;
  }

  beforeAll(async () => {
    resetAllRateLimits();
    setEmailTransportForTesting(null);

    const latest = await db
      .select({ seq: auditLogs.sequenceNumber })
      .from(auditLogs)
      .orderBy(asc(auditLogs.sequenceNumber));
    startSeq = latest.length > 0 ? latest[latest.length - 1].seq + 1 : 1;

    const regRes = await userAgent
      .post('/api/auth/register')
      .set('X-Forwarded-For', '198.51.100.201')
      .set('X-Requested-With', 'TrustVault')
      .send({
        name: userName,
        email: userEmail,
        password: initialPassword,
      });

    expect(regRes.status).toBe(201);
    userId = regRes.body.user.id;
  });

  beforeEach(() => {
    resetAllRateLimits();
    setRecoveryTokenVerifierForTesting(null);
  });

  afterAll(async () => {
    setEmailTransportForTesting(null);
    setRecoveryTokenVerifierForTesting(null);
    for (const [key, value] of Object.entries(savedEnv)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
    resetAllRateLimits();
    await pool.end();
  });

  test('Validates empty/invalid email addresses and malformed OTP codes with HTTP 400', async () => {
    const emptyRes = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '203.0.113.201')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: '' });
    expect(emptyRes.status).toBe(400);
    expect(emptyRes.body.error).toMatch(/valid email/i);

    const invalidEmailRes = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '203.0.113.202')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: 'not-an-email' });
    expect(invalidEmailRes.status).toBe(400);

    const invalidOtpRes = await request(app)
      .post('/api/auth/verify-reset-otp')
      .set('X-Forwarded-For', '203.0.113.202')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail, otp: '12ab' });
    expect(invalidOtpRes.status).toBe(400);
    expect(invalidOtpRes.body.error).toMatch(/6-digit/i);
  });

  test('Resolves Gmail SMTP config automatically from GMAIL_USER and space-formatted GMAIL_APP_PASSWORD', () => {
    setEmailTransportForTesting(null);
    delete process.env.SMTP_HOST;
    delete process.env.SMTP_USER;
    delete process.env.SMTP_PASS;
    process.env.GMAIL_USER = 'vault.sender@gmail.com';
    process.env.GMAIL_APP_PASSWORD = 'abcd efgh ijkl mnop';
    delete process.env.GMAIL_FROM;

    const cfg = resolveEmailConfig();
    expect(cfg).not.toBeNull();
    expect(cfg?.provider).toBe('gmail');
    expect(cfg?.host).toBe('smtp.gmail.com');
    expect(cfg?.port).toBe(465);
    expect(cfg?.secure).toBe(true);
    expect(cfg?.user).toBe('vault.sender@gmail.com');
    expect(cfg?.pass).toBe('abcdefghijklmnop');
    expect(cfg?.from).toBe('TrustVault <vault.sender@gmail.com>');
    expect(isEmailServiceConfigured()).toBe(true);

    delete process.env.GMAIL_USER;
    delete process.env.GMAIL_APP_PASSWORD;
  });

  test('Returns HTTP 503 (never fake success or fake OTP) when Gmail/SMTP is not configured', async () => {
    setEmailTransportForTesting(null);
    delete process.env.GMAIL_USER;
    delete process.env.GMAIL_APP_PASSWORD;
    delete process.env.SMTP_HOST;
    delete process.env.SMTP_USER;
    delete process.env.SMTP_PASS;

    const res = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '203.0.113.203')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail });

    expect(res.status).toBe(503);
    expect(res.body.error).toMatch(/GMAIL_USER/i);
    expect(res.body.otp).toBeUndefined();

    const rows = await db
      .select()
      .from(passwordResetTokens)
      .where(eq(passwordResetTokens.userId, userId));
    expect(rows.length).toBe(0);
  });

  test('Returns HTTP 502 and deletes OTP record when email delivery fails', async () => {
    const failingTransport = {
      sendMail: async () => {
        throw new Error('SMTP connection refused');
      },
    } as unknown as Transporter;
    setEmailTransportForTesting(failingTransport);

    const res = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '203.0.113.204')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail });

    expect(res.status).toBe(502);
    expect(res.body.error).toMatch(/unable to send/i);

    const rows = await db
      .select()
      .from(passwordResetTokens)
      .where(eq(passwordResetTokens.userId, userId));
    expect(rows.length).toBe(0);
  });

  test('Does not disclose unregistered emails and sends no OTP email for unknown addresses', async () => {
    const sent: CapturedMessage[] = [];
    setEmailTransportForTesting(createCapturingTransport(sent));

    const res = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '203.0.113.205')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: `nobody.${suffix}@trustvault.test` });

    expect(res.status).toBe(200);
    expect(res.body.message).toMatch(/if an account is registered/i);
    expect(sent.length).toBe(0);
  });

  test('Complete OTP flow: sends 6-digit OTP (no reset link), hashes OTP in DB, verifies OTP once, updates bcrypt password without old password, returns "Password Reset Successfully", revokes sessions, and logs in with new password', async () => {
    const sent: CapturedMessage[] = [];
    setEmailTransportForTesting(createCapturingTransport(sent));

    // Confirm existing session works before reset
    const meBefore = await userAgent.get('/api/auth/me');
    expect(meBefore.status).toBe(200);

    // 1. Request OTP
    const forgotRes = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '203.0.113.206')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail });

    expect(forgotRes.status).toBe(200);
    expect(forgotRes.body.otp).toBeUndefined();
    expect(sent.length).toBe(1);
    expect(sent[0].to).toBe(userEmail);
    // Must send an OTP code, NEVER a password reset link
    expect(sent[0].text).not.toMatch(/\/reset-password/i);
    expect(sent[0].html).not.toMatch(/\/reset-password/i);

    const otpCode = extractOtpFromEmail(sent[0].text);
    expect(otpCode).toMatch(/^\d{6}$/);

    // 2. Verify DB stores ONLY hashed OTP, never plaintext 6-digit code
    const [otpRow] = await db
      .select()
      .from(passwordResetTokens)
      .where(eq(passwordResetTokens.userId, userId))
      .orderBy(desc(passwordResetTokens.createdAt))
      .limit(1);

    expect(otpRow).toBeDefined();
    expect(otpRow.tokenHash).not.toBe(otpCode);
    expect(otpRow.tokenHash).toHaveLength(64);
    expect(otpRow.verifiedAt).toBeNull();
    expect(otpRow.usedAt).toBeNull();

    // 3. Wrong OTP fails and increments attemptCount
    const wrongOtp = otpCode === '000000' ? '111111' : '000000';
    const wrongVerify = await request(app)
      .post('/api/auth/verify-reset-otp')
      .set('X-Forwarded-For', '203.0.113.207')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail, otp: wrongOtp });
    expect(wrongVerify.status).toBe(400);

    // 4. Correct OTP verifies and returns a single-use resetToken
    const okVerify = await request(app)
      .post('/api/auth/verify-reset-otp')
      .set('X-Forwarded-For', '203.0.113.208')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail, otp: otpCode });
    expect(okVerify.status).toBe(200);
    expect(okVerify.body.verified).toBe(true);
    expect(typeof okVerify.body.resetToken).toBe('string');
    expect(okVerify.body.resetToken.length).toBeGreaterThanOrEqual(64);

    const resetToken = okVerify.body.resetToken as string;

    // 5. Same OTP cannot be verified a second time (single-use)
    const replayOtp = await request(app)
      .post('/api/auth/verify-reset-otp')
      .set('X-Forwarded-For', '203.0.113.209')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail, otp: otpCode });
    expect(replayOtp.status).toBe(400);

    // 6. Weak password & mismatched confirmPassword are rejected without burning resetToken
    const weakRes = await request(app)
      .post('/api/auth/reset-password')
      .set('X-Forwarded-For', '203.0.113.210')
      .set('X-Requested-With', 'TrustVault')
      .send({
        resetToken,
        newPassword: 'weak',
        confirmPassword: 'weak',
      });
    expect(weakRes.status).toBe(400);

    const mismatchRes = await request(app)
      .post('/api/auth/reset-password')
      .set('X-Forwarded-For', '203.0.113.211')
      .set('X-Requested-With', 'TrustVault')
      .send({
        resetToken,
        newPassword: updatedPassword,
        confirmPassword: 'DifferentPass999',
      });
    expect(mismatchRes.status).toBe(400);
    expect(mismatchRes.body.error).toMatch(/do not match/i);

    // 7. Valid password reset (NO old password required) returns exact message
    const resetRes = await request(app)
      .post('/api/auth/reset-password')
      .set('X-Forwarded-For', '203.0.113.212')
      .set('X-Requested-With', 'TrustVault')
      .send({
        resetToken,
        newPassword: updatedPassword,
        confirmPassword: updatedPassword,
      });
    expect(resetRes.status).toBe(200);
    expect(resetRes.body.message).toBe('Password Reset Successfully');

    // 8. Verify bcrypt hash stored (never plaintext)
    const [dbUser] = await db
      .select()
      .from(users)
      .where(eq(users.id, userId))
      .limit(1);
    expect(dbUser.passwordHash).toBeTruthy();
    expect(dbUser.passwordHash).not.toBe(updatedPassword);
    expect(dbUser.passwordHash!.startsWith('$2')).toBe(true);
    expect(await verifyPassword(updatedPassword, dbUser.passwordHash!)).toBe(true);

    // 9. Prior active session is immediately revoked
    const meAfter = await userAgent.get('/api/auth/me');
    expect(meAfter.status).toBe(401);

    // 10. Reusing resetToken fails (single-use)
    const replayReset = await request(app)
      .post('/api/auth/reset-password')
      .set('X-Forwarded-For', '203.0.113.213')
      .set('X-Requested-With', 'TrustVault')
      .send({
        resetToken,
        newPassword: 'AnotherPassword999',
        confirmPassword: 'AnotherPassword999',
      });
    expect(replayReset.status).toBe(400);

    // 11. Old password fails login; new password succeeds with 1 LOGIN audit entry
    const auditsBefore = await countLoginAudits();

    const oldLogin = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', '203.0.113.214')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail, password: initialPassword });
    expect(oldLogin.status).toBe(401);

    const newLogin = await userAgent
      .post('/api/auth/login')
      .set('X-Forwarded-For', '203.0.113.214')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail, password: updatedPassword });
    expect(newLogin.status).toBe(200);
    expect(newLogin.body.user.email).toBe(userEmail);

    const auditsAfter = await countLoginAudits();
    expect(auditsAfter).toBe(auditsBefore + 1);
  });

  test('Permanently invalidates an OTP after 5 wrong verification attempts', async () => {
    const sent: CapturedMessage[] = [];
    setEmailTransportForTesting(createCapturingTransport(sent));

    const forgotRes = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '203.0.113.215')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail });
    expect(forgotRes.status).toBe(200);

    const realOtp = extractOtpFromEmail(sent[0].text);
    const badOtp = realOtp === '999999' ? '888888' : '999999';

    for (let i = 0; i < 5; i++) {
      const failRes = await request(app)
        .post('/api/auth/verify-reset-otp')
        .set('X-Forwarded-For', `203.0.113.${220 + i}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userEmail, otp: badOtp });
      expect(failRes.status).toBe(400);
    }

    // Even after resetting middleware rate limits, the OTP itself is permanently invalidated in DB
    resetAllRateLimits();
    const afterLockout = await request(app)
      .post('/api/auth/verify-reset-otp')
      .set('X-Forwarded-For', '203.0.113.229')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail, otp: realOtp });
    expect(afterLockout.status).toBe(400);
  });

  test('Rejects expired OTP verification codes', async () => {
    const sent: CapturedMessage[] = [];
    setEmailTransportForTesting(createCapturingTransport(sent));

    const forgotRes = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '203.0.113.230')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail });
    expect(forgotRes.status).toBe(200);

    const realOtp = extractOtpFromEmail(sent[0].text);

    // Backdate expiration in PostgreSQL
    await db
      .update(passwordResetTokens)
      .set({ expiresAt: new Date(Date.now() - 60_000) })
      .where(eq(passwordResetTokens.userId, userId));

    const verifyExpired = await request(app)
      .post('/api/auth/verify-reset-otp')
      .set('X-Forwarded-For', '203.0.113.231')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: userEmail, otp: realOtp });
    expect(verifyExpired.status).toBe(400);
    expect(verifyExpired.body.error).toMatch(/invalid or expired/i);
  });

  test('Enforces HTTP 429 rate limits on forgot-password, verify-reset-otp, and reset-password', async () => {
    const sent: CapturedMessage[] = [];
    setEmailTransportForTesting(createCapturingTransport(sent));

    // Account rate limit on forgot-password (max 3 per email)
    for (let i = 0; i < 3; i++) {
      const res = await request(app)
        .post('/api/auth/forgot-password')
        .set('X-Forwarded-For', `198.51.100.${10 + i}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: `ratelimit.${suffix}@trustvault.test` });
      expect(res.status).toBe(200);
    }

    const forgotBlocked = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', '198.51.100.99')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: `ratelimit.${suffix}@trustvault.test` });
    expect(forgotBlocked.status).toBe(429);
    expect(forgotBlocked.headers['retry-after']).toBeDefined();

    // Account rate limit on verify-reset-otp (max 5 per email)
    for (let i = 0; i < 5; i++) {
      const res = await request(app)
        .post('/api/auth/verify-reset-otp')
        .set('X-Forwarded-For', `198.51.100.${30 + i}`)
        .set('X-Requested-With', 'TrustVault')
        .send({ email: `otpcheck.${suffix}@trustvault.test`, otp: '123456' });
      expect(res.status).toBe(400);
    }

    const verifyBlocked = await request(app)
      .post('/api/auth/verify-reset-otp')
      .set('X-Forwarded-For', '198.51.100.98')
      .set('X-Requested-With', 'TrustVault')
      .send({ email: `otpcheck.${suffix}@trustvault.test`, otp: '123456' });
    expect(verifyBlocked.status).toBe(429);
    expect(verifyBlocked.headers['retry-after']).toBeDefined();

    // IP rate limit on reset-password (max 10 per IP)
    const resetIp = '198.51.100.180';
    for (let i = 0; i < 10; i++) {
      const res = await request(app)
        .post('/api/auth/reset-password')
        .set('X-Forwarded-For', resetIp)
        .set('X-Requested-With', 'TrustVault')
        .send({
          resetToken: `${i}`.repeat(64),
          newPassword: 'BlockedResetPass123',
          confirmPassword: 'BlockedResetPass123',
        });
      expect(res.status).toBe(400);
    }

    const resetBlocked = await request(app)
      .post('/api/auth/reset-password')
      .set('X-Forwarded-For', resetIp)
      .set('X-Requested-With', 'TrustVault')
      .send({
        resetToken: 'a'.repeat(64),
        newPassword: 'BlockedResetPass123',
        confirmPassword: 'BlockedResetPass123',
      });
    expect(resetBlocked.status).toBe(429);
    expect(resetBlocked.headers['retry-after']).toBeDefined();
  });

  describe('Firebase Google Ownership Recovery (Zero-SMTP Password Recovery)', () => {
    const googleRecoveryPassword = 'GoogleRecoveredPass789';

    test('Real Firebase adminAuth.verifyIdToken rejects forged/invalid ID tokens with HTTP 401', async () => {
      setRecoveryTokenVerifierForTesting(null);

      const res = await request(app)
        .post('/api/auth/forgot-password/verify-google')
        .set('X-Forwarded-For', '203.0.113.240')
        .set('X-Requested-With', 'TrustVault')
        .send({
          email: userEmail,
          idToken: 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.forged.signature',
        });

      expect(res.status).toBe(401);
      expect(res.body.error).toMatch(/verification failed/i);
    });

    test('Rejects mismatched Google account, unverified Google email, stale auth_time, and unregistered Gmail', async () => {
      const nowSec = Math.floor(Date.now() / 1000);

      // 1. Mismatched Google email -> 403
      setRecoveryTokenVerifierForTesting(async () => ({
        uid: 'google-uid-other',
        email: 'different.user@gmail.com',
        email_verified: true,
        auth_time: nowSec,
      }));
      const mismatchRes = await request(app)
        .post('/api/auth/forgot-password/verify-google')
        .set('X-Forwarded-For', '203.0.113.241')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userEmail, idToken: 'valid-length-test-token-00000001' });
      expect(mismatchRes.status).toBe(403);
      expect(mismatchRes.body.error).toMatch(/does not match/i);

      // 2. Unverified Google email -> 403
      setRecoveryTokenVerifierForTesting(async () => ({
        uid: 'google-uid-unverified',
        email: userEmail,
        email_verified: false,
        auth_time: nowSec,
      }));
      const unverifiedRes = await request(app)
        .post('/api/auth/forgot-password/verify-google')
        .set('X-Forwarded-For', '203.0.113.242')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userEmail, idToken: 'valid-length-test-token-00000002' });
      expect(unverifiedRes.status).toBe(403);

      // 3. Stale auth_time (> 10 minutes old) -> 401
      setRecoveryTokenVerifierForTesting(async () => ({
        uid: 'google-uid-stale',
        email: userEmail,
        email_verified: true,
        auth_time: nowSec - 900,
      }));
      const staleRes = await request(app)
        .post('/api/auth/forgot-password/verify-google')
        .set('X-Forwarded-For', '203.0.113.243')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userEmail, idToken: 'valid-length-test-token-00000003' });
      expect(staleRes.status).toBe(401);

      // 4. Valid fresh Google verification for an unregistered email -> 404
      const unregisteredEmail = `notregistered.${suffix}@gmail.com`;
      setRecoveryTokenVerifierForTesting(async () => ({
        uid: 'google-uid-unknown',
        email: unregisteredEmail,
        email_verified: true,
        auth_time: nowSec,
      }));
      const notFoundRes = await request(app)
        .post('/api/auth/forgot-password/verify-google')
        .set('X-Forwarded-For', '203.0.113.244')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: unregisteredEmail, idToken: 'valid-length-test-token-00000004' });
      expect(notFoundRes.status).toBe(404);
    });

    test('Complete zero-SMTP Google recovery flow: verifies ownership, resets password without old password, returns "Password Reset Successfully", revokes sessions, and logs in with new password', async () => {
      const nowSec = Math.floor(Date.now() / 1000);
      setRecoveryTokenVerifierForTesting(async () => ({
        uid: `google-uid-${suffix}`,
        email: userEmail,
        email_verified: true,
        auth_time: nowSec,
      }));

      // Confirm user currently has an active session from earlier login
      const meBefore = await userAgent.get('/api/auth/me');
      expect(meBefore.status).toBe(200);

      // 1. Verify Gmail ownership -> receives single-use resetToken
      const verifyRes = await request(app)
        .post('/api/auth/forgot-password/verify-google')
        .set('X-Forwarded-For', '203.0.113.245')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userEmail, idToken: 'valid-length-test-token-00000005' });

      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.verified).toBe(true);
      expect(typeof verifyRes.body.resetToken).toBe('string');

      const resetToken = verifyRes.body.resetToken as string;

      // Confirm DB stored ONLY SHA-256 hash of resetToken
      const [record] = await db
        .select()
        .from(passwordResetTokens)
        .where(eq(passwordResetTokens.resetTokenHash, hashSessionToken(resetToken)))
        .limit(1);
      expect(record).toBeDefined();
      expect(record.verifiedAt).not.toBeNull();
      expect(record.usedAt).toBeNull();

      // 2. Reset password without old password -> exact message "Password Reset Successfully"
      const resetRes = await request(app)
        .post('/api/auth/reset-password')
        .set('X-Forwarded-For', '203.0.113.246')
        .set('X-Requested-With', 'TrustVault')
        .send({
          resetToken,
          newPassword: googleRecoveryPassword,
          confirmPassword: googleRecoveryPassword,
        });
      expect(resetRes.status).toBe(200);
      expect(resetRes.body.message).toBe('Password Reset Successfully');

      // 3. Prior active session is immediately revoked
      const meAfter = await userAgent.get('/api/auth/me');
      expect(meAfter.status).toBe(401);

      // 4. Replay of resetToken is rejected
      const replayRes = await request(app)
        .post('/api/auth/reset-password')
        .set('X-Forwarded-For', '203.0.113.247')
        .set('X-Requested-With', 'TrustVault')
        .send({
          resetToken,
          newPassword: 'AnotherPass999',
          confirmPassword: 'AnotherPass999',
        });
      expect(replayRes.status).toBe(400);

      // 5. Previous password fails login; new password succeeds login
      const oldLogin = await request(app)
        .post('/api/auth/login')
        .set('X-Forwarded-For', '203.0.113.248')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userEmail, password: updatedPassword });
      expect(oldLogin.status).toBe(401);

      const newLogin = await userAgent
        .post('/api/auth/login')
        .set('X-Forwarded-For', '203.0.113.248')
        .set('X-Requested-With', 'TrustVault')
        .send({ email: userEmail, password: googleRecoveryPassword });
      expect(newLogin.status).toBe(200);
      expect(newLogin.body.user.email).toBe(userEmail);
    });
  });
});
