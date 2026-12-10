import crypto from 'crypto';
import type { Response } from 'express';
import { count, desc, eq, isNull, sql } from 'drizzle-orm';
import { z } from 'zod';
import { db } from '../../db/index.ts';
import { auditLogs, documents, permissions, users } from '../../db/schema.ts';
import type { AuthRequest } from '../middleware/auth.ts';
import { verifyFullAuditChain } from '../services/auditService.ts';
import { getStorageStatus } from '../services/storageService.ts';
import { isValidUuid } from '../utils/crypto.ts';

const ADMIN_BOOTSTRAP_LOCK_ID = 74829104;
export const MIN_ADMIN_SETUP_SECRET_LENGTH = 16;

const updateRoleSchema = z.object({
  role: z.enum(['USER', 'ADMIN']),
});

export function getConfiguredAdminSetupSecret(): string | null {
  const raw = process.env.ADMIN_SETUP_SECRET?.trim() || '';
  if (raw.length < MIN_ADMIN_SETUP_SECRET_LENGTH) {
    return null;
  }
  return raw;
}

/**
 * Compares two secrets in constant time using SHA-256 digests so neither
 * secret contents nor secret length are leaked via timing side channels.
 */
function timingSafeSecretMatch(supplied: string, configured: string): boolean {
  const digestA = crypto.createHash('sha256').update(supplied, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(configured, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

export async function getAdminBootstrapStatus(
  _req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const existingAdmins = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.role, 'ADMIN'))
      .limit(1);

    const hasAdmin = existingAdmins.length > 0;
    const secretConfigured = Boolean(getConfiguredAdminSetupSecret());

    res.json({
      hasAdmin,
      secretConfigured,
      canClaimFirstAdmin: !hasAdmin && secretConfigured,
      requiresSecret: true,
    });
  } catch (error) {
    console.error('Admin bootstrap status error:', error);
    res.status(500).json({ error: 'Failed to check admin status.' });
  }
}

export async function claimInitialAdmin(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const userId = req.user!.id;

    // Never allow secret-less claims or weak secrets
    const configuredSecret = getConfiguredAdminSetupSecret();
    if (!configuredSecret) {
      res.status(403).json({
        error:
          'Initial administrator setup is disabled until a strong ADMIN_SETUP_SECRET (16+ characters) is configured on the server.',
      });
      return;
    }

    const suppliedSecret =
      typeof req.body?.secret === 'string' ? req.body.secret.trim() : '';

    const result = await db.transaction(async (tx) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(${ADMIN_BOOTSTRAP_LOCK_ID})`);

      // Strictly ONE-TIME ONLY: once any administrator exists, bootstrap is permanently locked
      const existingAdmins = await tx
        .select({ id: users.id })
        .from(users)
        .where(eq(users.role, 'ADMIN'))
        .limit(1);

      if (existingAdmins.length > 0) {
        return { ok: false as const, reason: 'ALREADY_INITIALIZED' as const };
      }

      if (!suppliedSecret || !timingSafeSecretMatch(suppliedSecret, configuredSecret)) {
        return { ok: false as const, reason: 'INVALID_SECRET' as const };
      }

      const [updated] = await tx
        .update(users)
        .set({ role: 'ADMIN', updatedAt: new Date() })
        .where(eq(users.id, userId))
        .returning({
          id: users.id,
          name: users.name,
          email: users.email,
          role: users.role,
        });

      return { ok: true as const, user: updated };
    });

    if (!result.ok) {
      if (result.reason === 'ALREADY_INITIALIZED') {
        res.status(403).json({
          error:
            'Initial administrator setup has already been completed and is permanently locked. Ask an existing administrator to update your role.',
        });
        return;
      }

      res.status(403).json({ error: 'Invalid administrator setup secret.' });
      return;
    }

    res.json({
      message: 'Initial administrator setup complete. One-time bootstrap is now permanently locked.',
      user: result.user,
    });
  } catch (error) {
    console.error('Admin bootstrap error:', error);
    res.status(500).json({ error: 'Failed to claim administrator role.' });
  }
}

export async function getAdminOverview(
  _req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const [[userCount], [activeDocCount], [activeShareCount], [auditCount]] =
      await Promise.all([
        db.select({ value: count() }).from(users),
        db
          .select({ value: count() })
          .from(documents)
          .where(isNull(documents.deletedAt)),
        db
          .select({ value: count() })
          .from(permissions)
          .where(isNull(permissions.revokedAt)),
        db.select({ value: count() }).from(auditLogs),
      ]);

    const chainVerification = await verifyFullAuditChain();

    res.json({
      stats: {
        totalUsers: Number(userCount?.value || 0),
        activeDocuments: Number(activeDocCount?.value || 0),
        activeShares: Number(activeShareCount?.value || 0),
        totalAuditEntries: Number(auditCount?.value || 0),
      },
      storage: getStorageStatus(),
      chainVerification,
    });
  } catch (error) {
    console.error('Admin overview error:', error);
    res.status(500).json({ error: 'Failed to load admin overview.' });
  }
}

export async function listAllUsers(
  _req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const allUsers = await db
      .select({
        id: users.id,
        name: users.name,
        email: users.email,
        role: users.role,
        createdAt: users.createdAt,
      })
      .from(users)
      .orderBy(desc(users.createdAt));

    const docCounts = await db
      .select({
        ownerId: documents.ownerId,
        total: count(),
      })
      .from(documents)
      .where(isNull(documents.deletedAt))
      .groupBy(documents.ownerId);

    const docCountMap = new Map<string, number>();
    docCounts.forEach((row) => docCountMap.set(row.ownerId, Number(row.total)));

    res.json({
      users: allUsers.map((u) => ({
        ...u,
        documentCount: docCountMap.get(u.id) || 0,
      })),
    });
  } catch (error) {
    console.error('Admin list users error:', error);
    res.status(500).json({ error: 'Failed to load users.' });
  }
}

export async function updateUserRole(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const targetUserId = req.params.userId;
    if (!isValidUuid(targetUserId)) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    const parsed = updateRoleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Role must be USER or ADMIN.' });
      return;
    }

    if (parsed.data.role === 'USER') {
      const admins = await db
        .select({ id: users.id })
        .from(users)
        .where(eq(users.role, 'ADMIN'));

      if (admins.length <= 1 && admins[0]?.id === targetUserId) {
        res.status(400).json({
          error: 'Cannot demote the last remaining administrator.',
        });
        return;
      }
    }

    const [updated] = await db
      .update(users)
      .set({ role: parsed.data.role, updatedAt: new Date() })
      .where(eq(users.id, targetUserId))
      .returning({
        id: users.id,
        name: users.name,
        email: users.email,
        role: users.role,
      });

    if (!updated) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    res.json({ user: updated });
  } catch (error) {
    console.error('Update user role error:', error);
    res.status(500).json({ error: 'Failed to update user role.' });
  }
}

export async function listAllDocuments(
  _req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const rows = await db
      .select({
        id: documents.id,
        title: documents.title,
        originalFilename: documents.originalFilename,
        extension: documents.extension,
        sizeBytes: documents.sizeBytes,
        storageProvider: documents.storageProvider,
        createdAt: documents.createdAt,
        deletedAt: documents.deletedAt,
        ownerId: documents.ownerId,
        ownerName: users.name,
        ownerEmail: users.email,
      })
      .from(documents)
      .innerJoin(users, eq(documents.ownerId, users.id))
      .orderBy(desc(documents.createdAt))
      .limit(200);

    res.json({ documents: rows });
  } catch (error) {
    console.error('Admin list documents error:', error);
    res.status(500).json({ error: 'Failed to load system documents.' });
  }
}
