import type { Response } from 'express';
import { and, desc, eq, inArray, or } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  auditLogs,
  documents,
  users,
} from '../../db/schema.ts';
import type { AuthRequest } from '../middleware/auth.ts';
import {
  AUDIT_ACTIONS,
  verifyFullAuditChain,
} from '../services/auditService.ts';
import { isValidUuid } from '../utils/crypto.ts';

export async function listAuditLogs(
  req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const user = req.user!;
    const actionFilter =
      typeof req.query.action === 'string' &&
      (AUDIT_ACTIONS as readonly string[]).includes(req.query.action)
        ? req.query.action
        : null;
    const docIdFilter =
      typeof req.query.documentId === 'string' && isValidUuid(req.query.documentId)
        ? req.query.documentId
        : null;

    const conditions = [];

    if (user.role !== 'ADMIN') {
      // Standard users can ONLY view audit logs for documents they own OR their own actions
      const ownedDocs = await db
        .select({ id: documents.id })
        .from(documents)
        .where(eq(documents.ownerId, user.id));
      const ownedDocIds = ownedDocs.map((d) => d.id);

      if (docIdFilter) {
        if (!ownedDocIds.includes(docIdFilter)) {
          res.status(403).json({
            error:
              'Forbidden: You can only view audit history for documents you own.',
          });
          return;
        }
        conditions.push(eq(auditLogs.documentId, docIdFilter));
      } else if (ownedDocIds.length > 0) {
        conditions.push(
          or(
            eq(auditLogs.actorUserId, user.id),
            inArray(auditLogs.documentId, ownedDocIds)
          )
        );
      } else {
        conditions.push(eq(auditLogs.actorUserId, user.id));
      }
    } else if (docIdFilter) {
      conditions.push(eq(auditLogs.documentId, docIdFilter));
    }


    if (actionFilter) {
      conditions.push(eq(auditLogs.action, actionFilter));
    }

    const whereClause =
      conditions.length === 0
        ? undefined
        : conditions.length === 1
          ? conditions[0]
          : and(...conditions);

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
      .where(whereClause)
      .orderBy(desc(auditLogs.sequenceNumber))
      .limit(200);

    const docIds = [
      ...new Set(rows.map((r) => r.documentId).filter(Boolean) as string[]),
    ];
    const targetIds = [
      ...new Set(rows.map((r) => r.targetUserId).filter(Boolean) as string[]),
    ];

    const docMap = new Map<string, string>();
    if (docIds.length > 0) {
      const docRows = await db
        .select({ id: documents.id, title: documents.title })
        .from(documents)
        .where(inArray(documents.id, docIds));
      docRows.forEach((d) => docMap.set(d.id, d.title));
    }

    const targetMap = new Map<string, { name: string; email: string }>();
    if (targetIds.length > 0) {
      const targetRows = await db
        .select({ id: users.id, name: users.name, email: users.email })
        .from(users)
        .where(inArray(users.id, targetIds));
      targetRows.forEach((u) => targetMap.set(u.id, { name: u.name, email: u.email }));
    }

    res.json({
      scope: user.role === 'ADMIN' ? 'SYSTEM' : 'USER_AND_OWNED_DOCUMENTS',
      logs: rows.map((r) => ({
        ...r,
        documentTitle: r.documentId ? docMap.get(r.documentId) || null : null,
        targetUserName: r.targetUserId
          ? targetMap.get(r.targetUserId)?.name || null
          : null,
        targetUserEmail: r.targetUserId
          ? targetMap.get(r.targetUserId)?.email || null
          : null,
      })),
    });
  } catch (error) {
    console.error('List audit logs error:', error);
    res.status(500).json({ error: 'Failed to retrieve audit logs.' });
  }
}

export async function verifyAuditLogs(
  _req: AuthRequest,
  res: Response
): Promise<void> {
  try {
    const verification = await verifyFullAuditChain();
    res.json({ verification });
  } catch (error) {
    console.error('Audit chain verification error:', error);
    res.status(500).json({ error: 'Failed to verify audit log hash chain.' });
  }
}
