import crypto from 'crypto';
import type { Request, Response } from 'express';
import { and, desc, eq, gt, isNull, ne } from 'drizzle-orm';
import { z } from 'zod';
import { db } from '../../db/index.ts';
import { passwordResetTokens, sessions, users } from '../../db/schema.ts';
import { adminAuth } from '../../lib/firebase-admin.ts';
import {
  clearSessionCookie,
  SESSION_TTL_HOURS,
  setSessionCookie,
  type AuthRequest,
} from '../middleware/auth.ts';
import {
  clearFailedLoginAttempts,
  recordFailedLoginAttempt,
} from '../middleware/rateLimit.ts';
import { appendAuditLog } from '../services/auditService.ts';
import {
  isEmailServiceConfigured,
  sendPasswordResetOtpEmail,
} from '../services/emailService.ts';
import { getConfiguredAdminSetupSecret } from './adminController.ts';
import {
  generateSessionToken,
  hashPassword,
  hashSessionToken,
  isValidUuid,
  verifyPassword,
} from '../utils/crypto.ts';

const registerSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters.').max(100),
  email: z.string().trim().email('Please provide a valid email address.').max(255),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters.')
    .max(128)
    .regex(/[A-Za-z]/, 'Password must contain at least one letter.')
    .regex(/[0-9]/, 'Password must contain at least one number.'),
});

const loginSchema = z.object({
  email: z.string().trim().email('Please provide a valid email address.'),
  password: z.string().min(1, 'Password is required.'),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().optional(),
  newPassword: z
    .string()
    .min(8, 'New password must be at least 8 characters.')
    .max(128)
    .regex(/[A-Za-z]/, 'New password must contain at least one letter.')
    .regex(/[0-9]/, 'New password must contain at least one number.'),
});

const forgotPasswordSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address.').max(255),
});

const verifyResetOtpSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address.').max(255),
  otp: z
    .string()
    .trim()
    .regex(/^\d{6}$/, 'Please enter the 6-digit verification code.'),
});

const verifyGoogleRecoverySchema = z.object({
  email: z.string().trim().email('Please enter a valid Gmail address.').max(255),
  idToken: z.string().trim().min(20, 'Missing Google verification token.'),
});

export interface VerifiedRecoveryClaims {
  uid: string;
  email?: string;
  email_verified?: boolean;
  auth_time?: number;
  iat?: number;
}

type RecoveryTokenVerifier = (idToken: string) => Promise<VerifiedRecoveryClaims>;

let recoveryTokenVerifierOverride: RecoveryTokenVerifier | null = null;

/**
 * Allows automated tests to supply a verifier without modifying production Firebase token verification.
 */
export function setRecoveryTokenVerifierForTesting(
  verifier: RecoveryTokenVerifier | null
): void {
  recoveryTokenVerifierOverride = verifier;
}

const resetPasswordSchema = z
  .object({
    resetToken: z
      .string()
      .trim()
      .min(32, 'Your verification session is invalid or has expired.')
      .max(256, 'Your verification session is invalid or has expired.'),
    newPassword: z
      .string()
      .min(8, 'Password must be at least 8 characters.')
      .max(128, 'Password must be 128 characters or fewer.')
      .regex(/[A-Za-z]/, 'Password must contain at least one letter.')
      .regex(/[0-9]/, 'Password must contain at least one number.'),
    confirmPassword: z.string().min(1, 'Please confirm your new password.'),
  })
  .refine((data) => data.newPassword === data.confirmPassword, {
    message: 'Passwords do not match.',
    path: ['confirmPassword'],
  });

const GENERIC_FORGOT_PASSWORD_OTP_MESSAGE =
  'If an account is registered with that email address, a 6-digit verification code has been sent.';
const MAX_OTP_ATTEMPTS = 5;
const POST_VERIFY_RESET_TTL_MINUTES = 10;

function getPasswordResetOtpTtlMinutes(): number {
  const raw =
    process.env.PASSWORD_RESET_OTP_TTL_MINUTES ||
    process.env.PASSWORD_RESET_TTL_MINUTES;
  const parsed = raw ? Number.parseInt(raw, 10) : 10;
  if (!Number.isFinite(parsed) || parsed < 3 || parsed > 30) {
    return 10;
  }
  return parsed;
}

function generateNumericOtp(): string {
  return String(crypto.randomInt(100000, 1000000));
}

function hashResetOtp(recordId: string, userId: string, otpCode: string): string {
  return crypto
    .createHash('sha256')
    .update(`trustvault-otp:${recordId}:${userId}:${otpCode}`)
    .digest('hex');
}

function timingSafeHexEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length === 0 || bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string') {
    return forwarded.split(',')[0].trim().slice(0, 64);
  }
  return (req.ip || req.socket.remoteAddress || '').slice(0, 64);
}

function sanitizeUser(user: typeof users.$inferSelect) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role === 'ADMIN' ? 'ADMIN' : 'USER',
    hasPassword: Boolean(user.passwordHash),
    hasGoogleAuth: Boolean(user.firebaseUid),
    createdAt: user.createdAt,
  };
}

export async function register(req: Request, res: Response): Promise<void> {
  try {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid registration data.',
      });
      return;
    }

    const name = parsed.data.name;
    const email = parsed.data.email.toLowerCase();
    const passwordHash = await hashPassword(parsed.data.password);

    const existing = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (existing.length > 0) {
      res
        .status(409)
        .json({ error: 'An account with this email address already exists.' });
      return;
    }

    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000);

    const createdUser = await db.transaction(async (tx) => {
      const [user] = await tx
        .insert(users)
        .values({
          name,
          email,
          passwordHash,
          role: 'USER',
        })
        .returning();

      await tx.insert(sessions).values({
        tokenHash,
        userId: user.id,
        ipAddress: getClientIp(req),
        userAgent: (req.headers['user-agent'] || '').slice(0, 255),
        expiresAt,
      });

      await appendAuditLog(tx, {
        actorUserId: user.id,
        action: 'LOGIN',
        metadata: { method: 'register', email: user.email },
      });

      return user;
    });

    setSessionCookie(req, res, rawToken);
    res.status(201).json({ user: sanitizeUser(createdUser) });
  } catch (error: unknown) {
    const pgCode = (error as { code?: string; cause?: { code?: string } })?.code ||
      (error as { cause?: { code?: string } })?.cause?.code;
    if (pgCode === '23505') {
      res
        .status(409)
        .json({ error: 'An account with this email address already exists.' });
      return;
    }
    console.error('Register error:', error);
    res.status(500).json({ error: 'Unable to complete registration.' });
  }
}

export async function login(req: Request, res: Response): Promise<void> {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid login credentials.',
      });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const [user] = await db
      .select()
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (!user || !user.passwordHash) {
      recordFailedLoginAttempt(email);
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const valid = await verifyPassword(parsed.data.password, user.passwordHash);
    if (!valid) {
      recordFailedLoginAttempt(email);
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    clearFailedLoginAttempts(email);

    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000);

    await db.transaction(async (tx) => {
      await tx.insert(sessions).values({
        tokenHash,
        userId: user.id,
        ipAddress: getClientIp(req),
        userAgent: (req.headers['user-agent'] || '').slice(0, 255),
        expiresAt,
      });

      await appendAuditLog(tx, {
        actorUserId: user.id,
        action: 'LOGIN',
        metadata: { method: 'password', email: user.email },
      });
    });

    setSessionCookie(req, res, rawToken);
    res.json({ user: sanitizeUser(user) });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Unable to sign in right now.' });
  }
}

export async function googleLogin(req: Request, res: Response): Promise<void> {
  try {
    const idToken =
      typeof req.body?.idToken === 'string'
        ? req.body.idToken
        : req.headers.authorization?.startsWith('Bearer ')
          ? req.headers.authorization.slice('Bearer '.length).trim()
          : '';

    if (!idToken) {
      res.status(400).json({ error: 'Missing Google ID token.' });
      return;
    }

    const decoded = await adminAuth.verifyIdToken(idToken);
    const email = (decoded.email || '').toLowerCase().trim();
    if (!email) {
      res.status(400).json({ error: 'Google account has no verified email.' });
      return;
    }

    const displayName =
      decoded.name?.trim() || email.split('@')[0] || 'TrustVault User';

    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000);

    const user = await db.transaction(async (tx) => {
      const existing = await tx
        .select()
        .from(users)
        .where(eq(users.email, email))
        .limit(1);

      let targetUser: typeof users.$inferSelect;

      if (existing.length > 0) {
        const [updated] = await tx
          .update(users)
          .set({
            firebaseUid: decoded.uid,
            updatedAt: new Date(),
          })
          .where(eq(users.id, existing[0].id))
          .returning();
        targetUser = updated;
      } else {
        const [inserted] = await tx
          .insert(users)
          .values({
            firebaseUid: decoded.uid,
            name: displayName,
            email,
            role: 'USER',
          })
          .onConflictDoUpdate({
            target: users.email,
            set: { firebaseUid: decoded.uid, updatedAt: new Date() },
          })
          .returning();
        targetUser = inserted;
      }

      await tx.insert(sessions).values({
        tokenHash,
        userId: targetUser.id,
        ipAddress: getClientIp(req),
        userAgent: (req.headers['user-agent'] || '').slice(0, 255),
        expiresAt,
      });

      await appendAuditLog(tx, {
        actorUserId: targetUser.id,
        action: 'LOGIN',
        metadata: { method: 'google_firebase', email: targetUser.email },
      });

      return targetUser;
    });

    setSessionCookie(req, res, rawToken);
    res.json({ user: sanitizeUser(user) });
  } catch (error) {
    console.error('Google sign-in error:', error);
    res.status(401).json({ error: 'Google authentication failed.' });
  }
}

export async function logout(req: AuthRequest, res: Response): Promise<void> {
  try {
    if (req.sessionId) {
      await db
        .update(sessions)
        .set({ revokedAt: new Date() })
        .where(eq(sessions.id, req.sessionId));
    }
    clearSessionCookie(req, res);
    res.json({ message: 'Signed out successfully.' });
  } catch (error) {
    console.error('Logout error:', error);
    clearSessionCookie(req, res);
    res.status(500).json({ error: 'Failed to revoke session.' });
  }
}

export async function getMe(req: AuthRequest, res: Response): Promise<void> {
  try {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const [user] = await db
      .select()
      .from(users)
      .where(eq(users.id, req.user.id))
      .limit(1);

    if (!user) {
      res.status(401).json({ error: 'User account not found.' });
      return;
    }

    const admins = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.role, 'ADMIN'))
      .limit(1);

    res.json({
      user: sanitizeUser(user),
      currentSessionId: req.sessionId || null,
      adminSetupAvailable:
        admins.length === 0 && Boolean(getConfiguredAdminSetupSecret()),
    });
  } catch (error) {
    console.error('Get current user error:', error);
    res.status(500).json({ error: 'Failed to load profile.' });
  }
}

export async function listMySessions(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const rows = await db
      .select({
        id: sessions.id,
        ipAddress: sessions.ipAddress,
        userAgent: sessions.userAgent,
        expiresAt: sessions.expiresAt,
        revokedAt: sessions.revokedAt,
        createdAt: sessions.createdAt,
      })
      .from(sessions)
      .where(eq(sessions.userId, req.user.id))
      .orderBy(desc(sessions.createdAt))
      .limit(20);

    res.json({
      sessions: rows.map((s) => ({
        ...s,
        isCurrent: s.id === req.sessionId,
        isActive: !s.revokedAt && new Date(s.expiresAt) > new Date(),
      })),
    });
  } catch (error) {
    console.error('List sessions error:', error);
    res.status(500).json({ error: 'Failed to retrieve sessions.' });
  }
}

export async function revokeMySession(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const sessionId = req.params.sessionId;
    if (!isValidUuid(sessionId)) {
      res.status(404).json({ error: 'Session not found.' });
      return;
    }

    const updated = await db
      .update(sessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(sessions.id, sessionId), eq(sessions.userId, req.user.id)))
      .returning({ id: sessions.id });

    if (updated.length === 0) {
      res.status(404).json({ error: 'Session not found.' });
      return;
    }

    if (sessionId === req.sessionId) {
      clearSessionCookie(req, res);
    }

    res.json({ message: 'Session revoked.' });
  } catch (error) {
    console.error('Revoke session error:', error);
    res.status(500).json({ error: 'Failed to revoke session.' });
  }
}

export async function changePassword(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const parsed = changePasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid password input.',
      });
      return;
    }

    const [user] = await db
      .select()
      .from(users)
      .where(eq(users.id, req.user.id))
      .limit(1);

    if (!user) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    if (user.passwordHash) {
      if (!parsed.data.currentPassword) {
        res.status(400).json({ error: 'Current password is required.' });
        return;
      }
      const matches = await verifyPassword(
        parsed.data.currentPassword,
        user.passwordHash
      );
      if (!matches) {
        res.status(401).json({ error: 'Current password is incorrect.' });
        return;
      }
    }

    const newHash = await hashPassword(parsed.data.newPassword);

    await db.transaction(async (tx) => {
      await tx
        .update(users)
        .set({ passwordHash: newHash, updatedAt: new Date() })
        .where(eq(users.id, user.id));

      // Revoke all other sessions on password change
      if (req.sessionId) {
        await tx
          .update(sessions)
          .set({ revokedAt: new Date() })
          .where(
            and(
              eq(sessions.userId, user.id),
              ne(sessions.id, req.sessionId),
              isNull(sessions.revokedAt)
            )
          );
      }
    });

    res.json({ message: 'Password updated and other sessions revoked.' });
  } catch (error) {
    console.error('Change password error:', error);
    res.status(500).json({ error: 'Unable to update password.' });
  }
}

export async function lookupUserByEmail(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const email = String(req.query.email || '').trim().toLowerCase();
    if (!email || !email.includes('@')) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }

    const [found] = await db
      .select({
        id: users.id,
        name: users.name,
        email: users.email,
      })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (!found) {
      res.status(404).json({ error: 'No registered user found with that email.' });
      return;
    }

    res.json({ user: found });
  } catch (error) {
    console.error('User lookup error:', error);
    res.status(500).json({ error: 'Failed to look up user.' });
  }
}

export async function forgotPassword(req: Request, res: Response): Promise<void> {
  try {
    const parsed = forgotPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Please enter a valid email address.',
      });
      return;
    }

    if (!isEmailServiceConfigured()) {
      res.status(503).json({
        error:
          'OTP email delivery is not configured on this server. Set GMAIL_USER and GMAIL_APP_PASSWORD (or SMTP_HOST, SMTP_USER, and SMTP_PASS) to enable OTP verification emails.',
      });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const [user] = await db
      .select({
        id: users.id,
        name: users.name,
        email: users.email,
      })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    // Avoid disclosing whether an email address is registered
    if (!user) {
      res.json({ message: GENERIC_FORGOT_PASSWORD_OTP_MESSAGE });
      return;
    }

    const recordId = crypto.randomUUID();
    const otpCode = generateNumericOtp();
    const otpHash = hashResetOtp(recordId, user.id, otpCode);
    const ttlMinutes = getPasswordResetOtpTtlMinutes();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlMinutes * 60 * 1000);

    await db.transaction(async (tx) => {
      // Invalidate any older unused OTP records for this account
      await tx
        .update(passwordResetTokens)
        .set({ usedAt: now })
        .where(
          and(
            eq(passwordResetTokens.userId, user.id),
            isNull(passwordResetTokens.usedAt)
          )
        );

      await tx.insert(passwordResetTokens).values({
        id: recordId,
        userId: user.id,
        tokenHash: otpHash,
        attemptCount: 0,
        expiresAt,
        ipAddress: getClientIp(req),
      });
    });

    try {
      await sendPasswordResetOtpEmail({
        to: user.email,
        recipientName: user.name,
        otpCode,
        expiresInMinutes: ttlMinutes,
      });
    } catch (mailError) {
      // Never leave an undelivered OTP active and never report a fake success
      await db
        .delete(passwordResetTokens)
        .where(eq(passwordResetTokens.id, recordId));

      console.error(
        'Password reset OTP email delivery failed:',
        mailError instanceof Error ? mailError.message : 'SMTP error'
      );
      res.status(502).json({
        error:
          'Unable to send the verification code email right now. Please try again later or contact your administrator.',
      });
      return;
    }

    res.json({ message: GENERIC_FORGOT_PASSWORD_OTP_MESSAGE });
  } catch (error) {
    console.error('Forgot password OTP error:', error);
    res.status(500).json({ error: 'Unable to process your password reset request.' });
  }
}

export async function verifyResetOtp(req: Request, res: Response): Promise<void> {
  try {
    const parsed = verifyResetOtpSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error:
          parsed.error.issues[0]?.message ||
          'Please enter a valid email address and 6-digit verification code.',
      });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const submittedOtp = parsed.data.otp;
    const now = new Date();

    const [user] = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (!user) {
      res.status(400).json({ error: 'Invalid or expired verification code.' });
      return;
    }

    const [activeOtp] = await db
      .select()
      .from(passwordResetTokens)
      .where(
        and(
          eq(passwordResetTokens.userId, user.id),
          isNull(passwordResetTokens.usedAt),
          isNull(passwordResetTokens.verifiedAt),
          gt(passwordResetTokens.expiresAt, now)
        )
      )
      .orderBy(desc(passwordResetTokens.createdAt))
      .limit(1);

    if (!activeOtp) {
      res.status(400).json({ error: 'Invalid or expired verification code.' });
      return;
    }

    const expectedHash = hashResetOtp(activeOtp.id, user.id, submittedOtp);
    const matches = timingSafeHexEquals(expectedHash, activeOtp.tokenHash);

    if (!matches) {
      const nextAttempts = activeOtp.attemptCount + 1;
      const exhausted = nextAttempts >= MAX_OTP_ATTEMPTS;

      await db
        .update(passwordResetTokens)
        .set({
          attemptCount: nextAttempts,
          ...(exhausted ? { usedAt: now } : {}),
        })
        .where(eq(passwordResetTokens.id, activeOtp.id));

      res.status(400).json({
        error: exhausted
          ? 'Too many incorrect verification attempts. Please request a new verification code.'
          : 'Invalid or expired verification code.',
      });
      return;
    }

    const rawResetToken = generateSessionToken();
    const resetTokenHash = hashSessionToken(rawResetToken);
    const resetExpiresAt = new Date(
      now.getTime() + POST_VERIFY_RESET_TTL_MINUTES * 60 * 1000
    );

    const [claimed] = await db
      .update(passwordResetTokens)
      .set({
        verifiedAt: now,
        resetTokenHash,
        expiresAt: resetExpiresAt,
      })
      .where(
        and(
          eq(passwordResetTokens.id, activeOtp.id),
          isNull(passwordResetTokens.usedAt),
          isNull(passwordResetTokens.verifiedAt),
          gt(passwordResetTokens.expiresAt, now)
        )
      )
      .returning({ id: passwordResetTokens.id });

    if (!claimed) {
      res.status(400).json({ error: 'Invalid or expired verification code.' });
      return;
    }

    res.json({
      verified: true,
      resetToken: rawResetToken,
      message: 'Verification code confirmed. Enter your new password below.',
    });
  } catch (error) {
    console.error('Verify reset OTP error:', error);
    res.status(500).json({ error: 'Unable to verify the code right now.' });
  }
}

export async function verifyGoogleRecovery(req: Request, res: Response): Promise<void> {
  try {
    const parsed = verifyGoogleRecoverySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error:
          parsed.error.issues[0]?.message ||
          'Please provide your registered Gmail address and complete Google verification.',
      });
      return;
    }

    const requestedEmail = parsed.data.email.toLowerCase();
    const verifier: RecoveryTokenVerifier =
      recoveryTokenVerifierOverride ||
      ((token: string) => adminAuth.verifyIdToken(token));

    let decoded: VerifiedRecoveryClaims;
    try {
      decoded = await verifier(parsed.data.idToken);
    } catch (verifyError) {
      console.error(
        'Google recovery token verification failed:',
        verifyError instanceof Error ? verifyError.message : 'Invalid token'
      );
      res.status(401).json({
        error: 'Google verification failed or expired. Please try again.',
      });
      return;
    }

    const verifiedEmail = (decoded.email || '').trim().toLowerCase();
    if (!verifiedEmail || decoded.email_verified !== true) {
      res.status(403).json({
        error: 'Your Google account must have a verified email address.',
      });
      return;
    }

    if (verifiedEmail !== requestedEmail) {
      res.status(403).json({
        error:
          'The Google account you verified does not match the email address you entered. Please select the matching Gmail account.',
      });
      return;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof decoded.auth_time === 'number' && nowSec - decoded.auth_time > 600) {
      res.status(401).json({
        error: 'Your Google verification is too old. Please verify your Gmail account again.',
      });
      return;
    }

    const [user] = await db
      .select({
        id: users.id,
        email: users.email,
      })
      .from(users)
      .where(eq(users.email, requestedEmail))
      .limit(1);

    if (!user) {
      res.status(404).json({
        error: 'No TrustVault account is registered with that email address.',
      });
      return;
    }

    const rawResetToken = generateSessionToken();
    const resetTokenHash = hashSessionToken(rawResetToken);
    const uniqueRecordHash = hashSessionToken(generateSessionToken());
    const now = new Date();
    const resetExpiresAt = new Date(
      now.getTime() + POST_VERIFY_RESET_TTL_MINUTES * 60 * 1000
    );

    await db.transaction(async (tx) => {
      // Invalidate any prior unused recovery records for this account
      await tx
        .update(passwordResetTokens)
        .set({ usedAt: now })
        .where(
          and(
            eq(passwordResetTokens.userId, user.id),
            isNull(passwordResetTokens.usedAt)
          )
        );

      await tx.insert(passwordResetTokens).values({
        userId: user.id,
        tokenHash: uniqueRecordHash,
        attemptCount: 0,
        verifiedAt: now,
        resetTokenHash,
        expiresAt: resetExpiresAt,
        ipAddress: getClientIp(req),
      });
    });

    res.json({
      verified: true,
      resetToken: rawResetToken,
      message: 'Gmail ownership verified. Enter your new password below.',
    });
  } catch (error) {
    console.error('Google recovery verification error:', error);
    res.status(500).json({ error: 'Unable to verify your email right now.' });
  }
}

export async function resetPassword(req: Request, res: Response): Promise<void> {
  try {
    const parsed = resetPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid password reset request.',
      });
      return;
    }

    const resetTokenHash = hashSessionToken(parsed.data.resetToken);
    const newHash = await hashPassword(parsed.data.newPassword);
    const now = new Date();

    const result = await db.transaction(async (tx) => {
      // Atomically consume the verified, single-use reset session
      const [consumed] = await tx
        .update(passwordResetTokens)
        .set({ usedAt: now })
        .where(
          and(
            eq(passwordResetTokens.resetTokenHash, resetTokenHash),
            isNull(passwordResetTokens.usedAt),
            gt(passwordResetTokens.expiresAt, now)
          )
        )
        .returning({
          id: passwordResetTokens.id,
          userId: passwordResetTokens.userId,
          verifiedAt: passwordResetTokens.verifiedAt,
        });

      if (!consumed || !consumed.verifiedAt) {
        return null;
      }

      const [updatedUser] = await tx
        .update(users)
        .set({
          passwordHash: newHash,
          updatedAt: now,
        })
        .where(eq(users.id, consumed.userId))
        .returning({
          id: users.id,
          email: users.email,
        });

      if (!updatedUser) {
        return null;
      }

      // Invalidate any remaining unused OTP records for this account
      await tx
        .update(passwordResetTokens)
        .set({ usedAt: now })
        .where(
          and(
            eq(passwordResetTokens.userId, updatedUser.id),
            isNull(passwordResetTokens.usedAt)
          )
        );

      // Revoke all active sessions so compromised sessions cannot persist
      await tx
        .update(sessions)
        .set({ revokedAt: now })
        .where(and(eq(sessions.userId, updatedUser.id), isNull(sessions.revokedAt)));

      return updatedUser;
    });

    if (!result) {
      res.status(400).json({
        error:
          'Your verification session has expired or was already used. Please request a new verification code.',
      });
      return;
    }

    clearFailedLoginAttempts(result.email);
    clearSessionCookie(req, res);

    res.json({
      message: 'Password Reset Successfully',
    });
  } catch (error) {
    console.error('Reset password error:', error);
    res.status(500).json({ error: 'Unable to reset your password right now.' });
  }
}
