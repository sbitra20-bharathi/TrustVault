import crypto from 'crypto';
import type { Response } from 'express';
import { and, count, desc, eq, inArray, isNull, ne, or } from 'drizzle-orm';
import { z } from 'zod';
import { db } from '../../db/index.ts';
import { auditLogs, documents, permissions, users } from '../../db/schema.ts';
import type { AuthRequest } from '../middleware/auth.ts';
import type { DocumentAuthRequest } from '../middleware/documentAuth.ts';
import { appendAuditLog } from '../services/auditService.ts';
import {
  buildPrivateStorageKey,
  deleteExternalPrivateObject,
  deletePrivateBlobInDb,
  getStorageStatus,
  readPrivateObject,
  storePrivateBlobInDb,
  uploadToS3IfConfigured,
} from '../services/storageService.ts';
import { isValidUuid, sha256Buffer } from '../utils/crypto.ts';
import { sanitizeFilename, validateUploadedFile } from '../utils/fileValidation.ts';

const shareSchema = z.object({
  email: z.string().trim().email('Please provide a valid registered user email.'),
  permission: z.enum(['VIEW', 'DOWNLOAD'], {
    message: 'Permission must be VIEW or DOWNLOAD.',
  }),
});

const updatePermissionSchema = z.object({
  permission: z.enum(['VIEW', 'DOWNLOAD'], {
    message: 'Permission must be VIEW or DOWNLOAD.',
  }),
});

const revokeSchema = z.object({
  targetUserId: z.string().optional(),
  email: z.string().trim().email().optional(),
});

function formatPublicDocument(doc: typeof documents.$inferSelect) {
  return {
    id: doc.id,
    ownerId: doc.ownerId,
    title: doc.title,
    description: doc.description,
    originalFilename: doc.originalFilename,
    mimeType: doc.mimeType,
    extension: doc.extension,
    sizeBytes: doc.sizeBytes,
    storageProvider: doc.storageProvider,
    contentSha256: doc.contentSha256,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
}

export async function getDashboardSummary(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const userId = req.user!.id;

    const myDocs = await db
      .select({ id: documents.id })
      .from(documents)
      .where(and(eq(documents.ownerId, userId), isNull(documents.deletedAt)));

    const myDocIds = myDocs.map((d) => d.id);

    let totalSharedByMe = 0;
    if (myDocIds.length > 0) {
      const sharedDocs = await db
        .selectDistinct({ documentId: permissions.documentId })
        .from(permissions)
        .where(
          and(
            inArray(permissions.documentId, myDocIds),
            isNull(permissions.revokedAt)
          )
        );
      totalSharedByMe = sharedDocs.length;
    }

    const [{ value: totalSharedWithMe }] = await db
      .select({ value: count() })
      .from(permissions)
      .innerJoin(documents, eq(permissions.documentId, documents.id))
      .where(
        and(
          eq(permissions.userId, userId),
          ne(documents.ownerId, userId),
          isNull(permissions.revokedAt),
          isNull(documents.deletedAt)
        )
      );

    // Recent audit activity scoped to actions by this user or on this user's owned documents
    const allOwnedDocIdsRows = await db
      .select({ id: documents.id })
      .from(documents)
      .where(eq(documents.ownerId, userId));
    const allOwnedIds = allOwnedDocIdsRows.map((d) => d.id);

    const activityCondition =
      allOwnedIds.length > 0
        ? or(
            eq(auditLogs.actorUserId, userId),
            inArray(auditLogs.documentId, allOwnedIds)
          )
        : eq(auditLogs.actorUserId, userId);

    const rawRecent = await db
      .select({
        id: auditLogs.id,
        sequenceNumber: auditLogs.sequenceNumber,
        action: auditLogs.action,
        documentId: auditLogs.documentId,
        actorUserId: auditLogs.actorUserId,
        targetUserId: auditLogs.targetUserId,
        metadata: auditLogs.metadata,
        timestampIso: auditLogs.timestampIso,
        currentHash: auditLogs.currentHash,
        actorName: users.name,
        actorEmail: users.email,
      })
      .from(auditLogs)
      .innerJoin(users, eq(auditLogs.actorUserId, users.id))
      .where(activityCondition)
      .orderBy(desc(auditLogs.sequenceNumber))
      .limit(12);

    // Attach document titles
    const docIdsInFeed = [
      ...new Set(rawRecent.map((r) => r.documentId).filter(Boolean) as string[]),
    ];
    const docMap = new Map<string, string>();
    if (docIdsInFeed.length > 0) {
      const docRows = await db
        .select({ id: documents.id, title: documents.title })
        .from(documents)
        .where(inArray(documents.id, docIdsInFeed));
      docRows.forEach((d) => docMap.set(d.id, d.title));
    }

    const recentActivity = rawRecent.map((entry) => ({
      ...entry,
      documentTitle: entry.documentId ? docMap.get(entry.documentId) || null : null,
    }));

    res.json({
      stats: {
        totalUploaded: myDocs.length,
        totalSharedByMe,
        totalSharedWithMe: Number(totalSharedWithMe || 0),
      },
      storage: getStorageStatus(),
      recentActivity,
    });
  } catch (error) {
    console.error('Dashboard summary error:', error);
    res.status(500).json({ error: 'Failed to load dashboard data.' });
  }
}

export async function uploadDocument(
  req: AuthRequest,
  res: Response
): Promise<void> {
  let uploadedS3Key: string | null = null;

  try {
    const uploadedFile = req.file;
    if (!uploadedFile) {
      res.status(400).json({ error: 'Please select a document file to upload.' });
      return;
    }

    const validation = validateUploadedFile(uploadedFile);
    if (!validation.ok) {
      res.status(400).json({ error: validation.error });
      return;
    }

    const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const title = rawTitle || validation.data.safeFilename;
    const description =
      typeof req.body?.description === 'string'
        ? req.body.description.trim().slice(0, 1000)
        : '';

    if (title.length > 200) {
      res.status(400).json({ error: 'Title must be 200 characters or fewer.' });
      return;
    }

    const documentId = crypto.randomUUID();
    const ownerId = req.user!.id;
    const storageKey = buildPrivateStorageKey(
      ownerId,
      documentId,
      validation.data.extension
    );
    const contentSha256 = sha256Buffer(uploadedFile.buffer);

    const storedInS3 = await uploadToS3IfConfigured({
      key: storageKey,
      buffer: uploadedFile.buffer,
      contentType: validation.data.canonicalMimeType,
    });
    const provider = storedInS3 ? 's3' : 'postgres';
    if (storedInS3) {
      uploadedS3Key = storageKey;
    }

    const createdDoc = await db.transaction(async (tx) => {
      const [doc] = await tx
        .insert(documents)
        .values({
          id: documentId,
          ownerId,
          title,
          description,
          originalFilename: validation.data.safeFilename,
          mimeType: validation.data.canonicalMimeType,
          extension: validation.data.extension,
          sizeBytes: uploadedFile.buffer.length,
          storageKey,
          storageProvider: provider,
          contentSha256,
        })
        .returning();

      if (provider === 'postgres') {
        await storePrivateBlobInDb(tx, {
          documentId: doc.id,
          buffer: uploadedFile.buffer,
        });
      }

      await appendAuditLog(tx, {
        actorUserId: ownerId,
        action: 'UPLOAD',
        documentId: doc.id,
        metadata: {
          title: doc.title,
          originalFilename: doc.originalFilename,
          extension: doc.extension,
          sizeBytes: doc.sizeBytes,
          contentSha256: doc.contentSha256,
        },
      });

      return doc;
    });

    res.status(201).json({ document: formatPublicDocument(createdDoc) });
  } catch (error) {
    if (uploadedS3Key) {
      await deleteExternalPrivateObject({
        key: uploadedS3Key,
        provider: 's3',
      }).catch(() => {});
    }
    console.error('Document upload error:', error);
    res.status(500).json({ error: 'Failed to upload document.' });
  }
}

export async function listMyDocuments(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const userId = req.user!.id;

    const docs = await db
      .select()
      .from(documents)
      .where(and(eq(documents.ownerId, userId), isNull(documents.deletedAt)))
      .orderBy(desc(documents.createdAt));

    const docIds = docs.map((d) => d.id);
    const shareCounts = new Map<string, number>();

    if (docIds.length > 0) {
      const activeShares = await db
        .select({ documentId: permissions.documentId })
        .from(permissions)
        .where(
          and(
            inArray(permissions.documentId, docIds),
            isNull(permissions.revokedAt)
          )
        );
      for (const s of activeShares) {
        shareCounts.set(s.documentId, (shareCounts.get(s.documentId) || 0) + 1);
      }
    }

    res.json({
      documents: docs.map((doc) => ({
        ...formatPublicDocument(doc),
        activeShareCount: shareCounts.get(doc.id) || 0,
      })),
    });
  } catch (error) {
    console.error('List my documents error:', error);
    res.status(500).json({ error: 'Failed to load your documents.' });
  }
}

export async function listSharedWithMe(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const userId = req.user!.id;

    const rows = await db
      .select({
        document: documents,
        permission: permissions.permission,
        sharedAt: permissions.updatedAt,
        ownerName: users.name,
        ownerEmail: users.email,
      })
      .from(permissions)
      .innerJoin(documents, eq(permissions.documentId, documents.id))
      .innerJoin(users, eq(documents.ownerId, users.id))
      .where(
        and(
          eq(permissions.userId, userId),
          ne(documents.ownerId, userId),
          isNull(permissions.revokedAt),
          isNull(documents.deletedAt)
        )
      )
      .orderBy(desc(permissions.updatedAt));

    res.json({
      documents: rows.map((row) => ({
        ...formatPublicDocument(row.document),
        permission: row.permission,
        sharedAt: row.sharedAt,
        owner: {
          id: row.document.ownerId,
          name: row.ownerName,
          email: row.ownerEmail,
        },
      })),
    });
  } catch (error) {
    console.error('List shared documents error:', error);
    res.status(500).json({ error: 'Failed to load shared documents.' });
  }
}

export async function getDocumentDetails(
  req: DocumentAuthRequest,
  res: Response
): Promise<void> {
  try {
    const { document, isOwner, isAdmin, effectivePermission } = req.docAccess!;

    const [owner] = await db
      .select({ id: users.id, name: users.name, email: users.email })
      .from(users)
      .where(eq(users.id, document.ownerId))
      .limit(1);

    let accessList: Array<{
      id: string;
      userId: string;
      userName: string;
      userEmail: string;
      permission: string;
      createdAt: Date;
      updatedAt: Date;
      revokedAt: Date | null;
    }> = [];

    if (isOwner || isAdmin) {
      accessList = await db
        .select({
          id: permissions.id,
          userId: permissions.userId,
          userName: users.name,
          userEmail: users.email,
          permission: permissions.permission,
          createdAt: permissions.createdAt,
          updatedAt: permissions.updatedAt,
          revokedAt: permissions.revokedAt,
        })
        .from(permissions)
        .innerJoin(users, eq(permissions.userId, users.id))
        .where(eq(permissions.documentId, document.id))
        .orderBy(desc(permissions.updatedAt));
    }

    res.json({
      document: {
        ...formatPublicDocument(document),
        owner,
        effectivePermission,
        isOwner,
        canManage: isOwner || isAdmin,
        canDownload:
          isOwner || effectivePermission === 'DOWNLOAD',
      },
      permissions: accessList,
    });
  } catch (error) {
    console.error('Get document details error:', error);
    res.status(500).json({ error: 'Failed to load document details.' });
  }
}

export async function viewDocumentContent(
  req: DocumentAuthRequest,
  res: Response
): Promise<void> {
  if (req.method !== 'GET') {
    res.status(405).json({ error: 'Method not allowed.' });
    return;
  }

  try {
    const { document } = req.docAccess!;
    const buffer = await readPrivateObject({
      documentId: document.id,
      key: document.storageKey,
      provider: document.storageProvider,
    });

    await db.transaction(async (tx) => {
      await appendAuditLog(tx, {
        actorUserId: req.user!.id,
        action: 'VIEW',
        documentId: document.id,
        metadata: {
          title: document.title,
          effectivePermission: req.docAccess!.effectivePermission,
        },
      });
    });

    const safeName = sanitizeFilename(document.originalFilename);
    res.setHeader('Content-Type', document.mimeType);
    res.setHeader('Content-Disposition', `inline; filename="${safeName}"`);
    res.setHeader('Accept-Ranges', 'none');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Document-Permission', req.docAccess!.effectivePermission);
    res.send(buffer);
  } catch (error) {
    console.error('View document error:', error);
    res.status(500).json({ error: 'Failed to stream document content.' });
  }
}

export async function downloadDocumentContent(
  req: DocumentAuthRequest,
  res: Response
): Promise<void> {
  if (req.method !== 'GET') {
    res.status(405).json({ error: 'Method not allowed.' });
    return;
  }

  try {
    const { document } = req.docAccess!;
    const buffer = await readPrivateObject({
      documentId: document.id,
      key: document.storageKey,
      provider: document.storageProvider,
    });

    await db.transaction(async (tx) => {
      await appendAuditLog(tx, {
        actorUserId: req.user!.id,
        action: 'DOWNLOAD',
        documentId: document.id,
        metadata: {
          title: document.title,
          originalFilename: document.originalFilename,
          effectivePermission: req.docAccess!.effectivePermission,
        },
      });
    });

    const safeName = sanitizeFilename(document.originalFilename);
    res.setHeader('Content-Type', document.mimeType);
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
    res.setHeader('Accept-Ranges', 'none');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(buffer);
  } catch (error) {
    console.error('Download document error:', error);
    res.status(500).json({ error: 'Failed to download document.' });
  }
}

export async function shareDocument(
  req: DocumentAuthRequest,
  res: Response
): Promise<void> {
  try {
    const { document } = req.docAccess!;
    const parsed = shareSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid sharing request.',
      });
      return;
    }

    const targetEmail = parsed.data.email.toLowerCase();
    const [targetUser] = await db
      .select()
      .from(users)
      .where(eq(users.email, targetEmail))
      .limit(1);

    if (!targetUser) {
      res.status(404).json({
        error: 'No registered user found with that email address.',
      });
      return;
    }

    if (targetUser.id === document.ownerId) {
      res.status(400).json({
        error: 'The document owner already has full access.',
      });
      return;
    }

    const permissionRecord = await db.transaction(async (tx) => {
      const now = new Date();
      const [upserted] = await tx
        .insert(permissions)
        .values({
          documentId: document.id,
          userId: targetUser.id,
          grantedBy: req.user!.id,
          permission: parsed.data.permission,
          revokedAt: null,
          updatedAt: now,
        })
        .onConflictDoUpdate({
          target: [permissions.documentId, permissions.userId],
          set: {
            permission: parsed.data.permission,
            grantedBy: req.user!.id,
            revokedAt: null,
            updatedAt: now,
          },
        })
        .returning();

      await appendAuditLog(tx, {
        actorUserId: req.user!.id,
        action: 'SHARE',
        documentId: document.id,
        targetUserId: targetUser.id,
        metadata: {
          permission: parsed.data.permission,
          targetEmail: targetUser.email,
          title: document.title,
        },
      });

      return upserted;
    });

    res.json({
      permission: {
        ...permissionRecord,
        userName: targetUser.name,
        userEmail: targetUser.email,
      },
    });
  } catch (error) {
    console.error('Share document error:', error);
    res.status(500).json({ error: 'Failed to share document.' });
  }
}

export async function updateDocumentPermission(
  req: DocumentAuthRequest,
  res: Response
): Promise<void> {
  try {
    const { document } = req.docAccess!;
    const targetUserId = req.params.targetUserId;
    if (!isValidUuid(targetUserId)) {
      res.status(404).json({ error: 'Target user not found.' });
      return;
    }

    const parsed = updatePermissionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid permission level.',
      });
      return;
    }

    const [existingPerm] = await db
      .select()
      .from(permissions)
      .where(
        and(
          eq(permissions.documentId, document.id),
          eq(permissions.userId, targetUserId),
          isNull(permissions.revokedAt)
        )
      )
      .limit(1);

    if (!existingPerm) {
      res.status(404).json({ error: 'Active permission record not found.' });
      return;
    }

    const [targetUser] = await db
      .select({ id: users.id, name: users.name, email: users.email })
      .from(users)
      .where(eq(users.id, targetUserId))
      .limit(1);

    const updated = await db.transaction(async (tx) => {
      const [row] = await tx
        .update(permissions)
        .set({
          permission: parsed.data.permission,
          grantedBy: req.user!.id,
          updatedAt: new Date(),
        })
        .where(eq(permissions.id, existingPerm.id))
        .returning();

      await appendAuditLog(tx, {
        actorUserId: req.user!.id,
        action: 'SHARE',
        documentId: document.id,
        targetUserId,
        metadata: {
          permission: parsed.data.permission,
          previousPermission: existingPerm.permission,
          targetEmail: targetUser?.email || '',
          title: document.title,
        },
      });

      return row;
    });

    res.json({ permission: updated });
  } catch (error) {
    console.error('Update permission error:', error);
    res.status(500).json({ error: 'Failed to update permission.' });
  }
}

export async function revokeDocumentAccess(
  req: DocumentAuthRequest,
  res: Response
): Promise<void> {
  try {
    const { document } = req.docAccess!;

    let targetUserId = req.params.targetUserId;
    if (!targetUserId) {
      const parsed = revokeSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Specify targetUserId or email to revoke.' });
        return;
      }
      if (parsed.data.targetUserId) {
        targetUserId = parsed.data.targetUserId;
      } else if (parsed.data.email) {
        const [u] = await db
          .select({ id: users.id })
          .from(users)
          .where(eq(users.email, parsed.data.email.toLowerCase()))
          .limit(1);
        if (!u) {
          res.status(404).json({ error: 'User not found.' });
          return;
        }
        targetUserId = u.id;
      }
    }

    if (!targetUserId || !isValidUuid(targetUserId)) {
      res.status(404).json({ error: 'Target user not found.' });
      return;
    }

    const [activePerm] = await db
      .select()
      .from(permissions)
      .where(
        and(
          eq(permissions.documentId, document.id),
          eq(permissions.userId, targetUserId),
          isNull(permissions.revokedAt)
        )
      )
      .limit(1);

    if (!activePerm) {
      res.status(404).json({
        error: 'No active permission exists for this user on this document.',
      });
      return;
    }

    const [targetUser] = await db
      .select({ email: users.email })
      .from(users)
      .where(eq(users.id, targetUserId))
      .limit(1);

    await db.transaction(async (tx) => {
      const now = new Date();
      await tx
        .update(permissions)
        .set({ revokedAt: now, updatedAt: now })
        .where(eq(permissions.id, activePerm.id));

      await appendAuditLog(tx, {
        actorUserId: req.user!.id,
        action: 'REVOKE',
        documentId: document.id,
        targetUserId,
        metadata: {
          previousPermission: activePerm.permission,
          targetEmail: targetUser?.email || '',
          title: document.title,
        },
      });
    });

    res.json({
      message: 'Access revoked immediately.',
      revokedUserId: targetUserId,
    });
  } catch (error) {
    console.error('Revoke access error:', error);
    res.status(500).json({ error: 'Failed to revoke access.' });
  }
}

export async function deleteDocument(
  req: DocumentAuthRequest,
  res: Response
): Promise<void> {
  try {
    const { document } = req.docAccess!;

    await db.transaction(async (tx) => {
      const now = new Date();
      await tx
        .update(documents)
        .set({ deletedAt: now, updatedAt: now })
        .where(eq(documents.id, document.id));

      await tx
        .update(permissions)
        .set({ revokedAt: now, updatedAt: now })
        .where(
          and(eq(permissions.documentId, document.id), isNull(permissions.revokedAt))
        );

      if (document.storageProvider === 'postgres') {
        await deletePrivateBlobInDb(tx, document.id);
      }

      await appendAuditLog(tx, {
        actorUserId: req.user!.id,
        action: 'DELETE',
        documentId: document.id,
        metadata: {
          title: document.title,
          originalFilename: document.originalFilename,
        },
      });
    });

    // Remove external private file binary (S3 or legacy local) after atomic DB commit
    if (document.storageProvider !== 'postgres') {
      await deleteExternalPrivateObject({
        key: document.storageKey,
        provider: document.storageProvider,
      }).catch((err) => {
        console.error('Private object cleanup error:', err);
      });
    }

    res.json({ message: 'Document deleted securely. Audit history retained.' });
  } catch (error) {
    console.error('Delete document error:', error);
    res.status(500).json({ error: 'Failed to delete document.' });
  }
}

export async function removeSharedDocumentForRecipient(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const user = req.user!;
    const documentId = req.params.id;
    if (!documentId || !isValidUuid(documentId)) {
      res.status(404).json({ error: 'Shared document not found.' });
      return;
    }

    const [doc] = await db
      .select()
      .from(documents)
      .where(and(eq(documents.id, documentId), isNull(documents.deletedAt)))
      .limit(1);

    if (!doc) {
      res.status(404).json({ error: 'Shared document not found.' });
      return;
    }

    if (doc.ownerId === user.id) {
      res.status(400).json({
        error:
          'You own this document. Use Delete Document to permanently delete it.',
      });
      return;
    }

    const [activePerm] = await db
      .select()
      .from(permissions)
      .where(
        and(
          eq(permissions.documentId, doc.id),
          eq(permissions.userId, user.id),
          isNull(permissions.revokedAt)
        )
      )
      .limit(1);

    if (!activePerm) {
      res.status(404).json({
        error: 'This document is not in your shared documents list.',
      });
      return;
    }

    await db.transaction(async (tx) => {
      const now = new Date();
      await tx
        .update(permissions)
        .set({ revokedAt: now, updatedAt: now })
        .where(
          and(
            eq(permissions.id, activePerm.id),
            eq(permissions.userId, user.id),
            isNull(permissions.revokedAt)
          )
        );

      await appendAuditLog(tx, {
        actorUserId: user.id,
        action: 'REVOKE',
        documentId: doc.id,
        targetUserId: user.id,
        metadata: {
          removedByRecipient: true,
          previousPermission: activePerm.permission,
          targetEmail: user.email,
          title: doc.title,
        },
      });
    });

    res.json({
      message:
        'Removed from your shared documents. The original owner document remains intact.',
      documentId: doc.id,
    });
  } catch (error) {
    console.error('Remove shared document error:', error);
    res.status(500).json({ error: 'Failed to remove shared document.' });
  }
}

export async function getDocumentAuditHistory(
  req: DocumentAuthRequest,
  res: Response
): Promise<void> {
  try {
    const { document } = req.docAccess!;

    const rows = await db
      .select({
        id: auditLogs.id,
        sequenceNumber: auditLogs.sequenceNumber,
        actorUserId: auditLogs.actorUserId,
        action: auditLogs.action,
        documentId: auditLogs.documentId,
        targetUserId: auditLogs.targetUserId,
        metadata: auditLogs.metadata,
        timestampIso: auditLogs.timestampIso,
        previousHash: auditLogs.previousHash,
        currentHash: auditLogs.currentHash,
        actorName: users.name,
        actorEmail: users.email,
      })
      .from(auditLogs)
      .innerJoin(users, eq(auditLogs.actorUserId, users.id))
      .where(eq(auditLogs.documentId, document.id))
      .orderBy(desc(auditLogs.sequenceNumber));

    const targetIds = [
      ...new Set(rows.map((r) => r.targetUserId).filter(Boolean) as string[]),
    ];
    const targetMap = new Map<string, { name: string; email: string }>();
    if (targetIds.length > 0) {
      const targetRows = await db
        .select({ id: users.id, name: users.name, email: users.email })
        .from(users)
        .where(inArray(users.id, targetIds));
      targetRows.forEach((u) => targetMap.set(u.id, { name: u.name, email: u.email }));
    }

    res.json({
      logs: rows.map((r) => ({
        ...r,
        documentTitle: document.title,
        targetUserName: r.targetUserId ? targetMap.get(r.targetUserId)?.name || null : null,
        targetUserEmail: r.targetUserId ? targetMap.get(r.targetUserId)?.email || null : null,
      })),
    });
  } catch (error) {
    console.error('Document audit history error:', error);
    res.status(500).json({ error: 'Failed to load document audit logs.' });
  }
}
