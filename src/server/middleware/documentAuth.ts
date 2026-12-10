import type { NextFunction, Response } from 'express';
import { and, eq, isNull } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  documents,
  permissions,
  type DocumentRecord,
} from '../../db/schema.ts';
import { isValidUuid } from '../utils/crypto.ts';
import type { AuthRequest } from './auth.ts';

export type RequiredDocumentAction = 'VIEW' | 'DOWNLOAD' | 'OWNER_ONLY';

export interface DocumentAccessContext {
  document: DocumentRecord;
  isOwner: boolean;
  isAdmin: boolean;
  effectivePermission: 'OWNER' | 'ADMIN' | 'VIEW' | 'DOWNLOAD';
}

export interface DocumentAuthRequest extends AuthRequest {
  docAccess?: DocumentAccessContext;
}

/**
 * Central server-side authorization middleware enforcing G1, G2, G3, and G4.
 * Queries live PostgreSQL ownership and non-revoked permissions on EVERY request.
 */
export function requireDocumentAccess(requiredAction: RequiredDocumentAction) {
  return async (
    req: DocumentAuthRequest,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    try {
      if (!req.user) {
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }

      const documentId = req.params.id;
      if (!documentId || !isValidUuid(documentId)) {
        res.status(404).json({ error: 'Document not found.' });
        return;
      }

      const [doc] = await db
        .select()
        .from(documents)
        .where(and(eq(documents.id, documentId), isNull(documents.deletedAt)))
        .limit(1);

      if (!doc) {
        res.status(404).json({ error: 'Document not found.' });
        return;
      }

      const isOwner = doc.ownerId === req.user.id;
      const isAdmin = req.user.role === 'ADMIN';

      // Owner has full rights to VIEW, DOWNLOAD, and OWNER_ONLY actions
      if (isOwner) {
        req.docAccess = {
          document: doc,
          isOwner: true,
          isAdmin,
          effectivePermission: 'OWNER',
        };
        next();
        return;
      }

      // G4: Owner-only operations (share, revoke, update permissions, delete, audit history)
      if (requiredAction === 'OWNER_ONLY') {
        if (isAdmin) {
          req.docAccess = {
            document: doc,
            isOwner: false,
            isAdmin: true,
            effectivePermission: 'ADMIN',
          };
          next();
          return;
        }
        res.status(403).json({
          error:
            'Forbidden: Only the document owner or an explicitly authorized administrator can perform this operation.',
        });
        return;
      }

      // G1 & G2: Verify live, non-revoked permission in PostgreSQL on every request
      const [activePerm] = await db
        .select()
        .from(permissions)
        .where(
          and(
            eq(permissions.documentId, doc.id),
            eq(permissions.userId, req.user.id),
            isNull(permissions.revokedAt)
          )
        )
        .limit(1);

      if (!activePerm) {
        res.status(403).json({
          error: 'Forbidden: You do not have permission to access this document.',
        });
        return;
      }

      // G3: Strict permission enforcement — VIEW can never download
      if (requiredAction === 'DOWNLOAD' && activePerm.permission !== 'DOWNLOAD') {
        res.status(403).json({
          error:
            'Forbidden: Your current VIEW permission does not allow downloading this document.',
        });
        return;
      }

      req.docAccess = {
        document: doc,
        isOwner: false,
        isAdmin,
        effectivePermission:
          activePerm.permission === 'DOWNLOAD' ? 'DOWNLOAD' : 'VIEW',
      };
      next();
    } catch (error) {
      console.error('Document authorization check failed:', error);
      res.status(500).json({ error: 'Authorization check failed.' });
    }
  };
}
