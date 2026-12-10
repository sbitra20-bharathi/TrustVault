import type { NextFunction, Request, Response } from 'express';
import { and, eq, gt, isNull } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import { sessions, users } from '../../db/schema.ts';
import { adminAuth } from '../../lib/firebase-admin.ts';
import { hashSessionToken } from '../utils/crypto.ts';

export const SESSION_COOKIE_NAME = 'tv_session';
export const SESSION_TTL_HOURS = Math.max(
  1,
  Number.parseInt(process.env.SESSION_TTL_HOURS || '24', 10) || 24
);

export interface AuthenticatedUser {
  id: string;
  email: string;
  name: string;
  role: 'USER' | 'ADMIN';
  firebaseUid: string | null;
}

export interface AuthRequest extends Request {
  user?: AuthenticatedUser;
  sessionId?: string;
}

export function isSecureTransport(req: Request): boolean {
  return (
    req.secure ||
    req.headers['x-forwarded-proto'] === 'https' ||
    process.env.NODE_ENV === 'production'
  );
}

export function setSessionCookie(
  req: Request,
  res: Response,
  rawToken: string
): void {
  const maxAgeSeconds = SESSION_TTL_HOURS * 3600;
  const secure = isSecureTransport(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSeconds}`,
  ];

  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }

  res.append('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(req: Request, res: Response): void {
  const secure = isSecureTransport(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
  ];

  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }

  res.append('Set-Cookie', parts.join('; '));
}

/**
 * CSRF protection for cookie-authenticated state-changing endpoints.
 * Verifies Origin matches Host/X-Forwarded-Host when Origin is sent by a browser,
 * or accepts explicit custom header X-Requested-With on same-origin SPA calls.
 */
export function csrfProtection(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }

  const forwardedHost = (req.headers['x-forwarded-host'] as string | undefined)
    ?.split(',')[0]
    .trim();
  const host = forwardedHost || req.headers.host;

  const origin = req.headers.origin;
  if (origin) {
    try {
      const originHost = new URL(origin).host;
      if (host && originHost !== host) {
        res.status(403).json({ error: 'Forbidden: Cross-origin request rejected.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Forbidden: Invalid Origin header.' });
      return;
    }
  } else if (req.headers.referer) {
    try {
      const refererHost = new URL(req.headers.referer).host;
      if (host && refererHost !== host) {
        res.status(403).json({ error: 'Forbidden: Cross-origin referer rejected.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Forbidden: Invalid Referer header.' });
      return;
    }
  }

  next();
}

export async function requireAuth(
  req: AuthRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    // 1. Check server-side HttpOnly session cookie
    const rawCookieToken = req.cookies?.[SESSION_COOKIE_NAME] as
      | string
      | undefined;

    if (rawCookieToken) {
      const tokenHash = hashSessionToken(rawCookieToken);
      const now = new Date();

      const rows = await db
        .select({
          sessionId: sessions.id,
          userId: users.id,
          email: users.email,
          name: users.name,
          role: users.role,
          firebaseUid: users.firebaseUid,
        })
        .from(sessions)
        .innerJoin(users, eq(sessions.userId, users.id))
        .where(
          and(
            eq(sessions.tokenHash, tokenHash),
            isNull(sessions.revokedAt),
            gt(sessions.expiresAt, now)
          )
        )
        .limit(1);

      if (rows.length > 0) {
        const row = rows[0];
        req.user = {
          id: row.userId,
          email: row.email,
          name: row.name,
          role: row.role === 'ADMIN' ? 'ADMIN' : 'USER',
          firebaseUid: row.firebaseUid,
        };
        req.sessionId = row.sessionId;
        next();
        return;
      }
    }

    // 2. Fallback: Firebase ID Token via Authorization Bearer header
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const idToken = authHeader.slice('Bearer '.length).trim();
      if (idToken) {
        try {
          const decoded = await adminAuth.verifyIdToken(idToken);
          const email = (decoded.email || '').toLowerCase().trim();
          if (email) {
            const existing = await db
              .select()
              .from(users)
              .where(eq(users.email, email))
              .limit(1);

            if (existing.length > 0) {
              const u = existing[0];
              req.user = {
                id: u.id,
                email: u.email,
                name: u.name,
                role: u.role === 'ADMIN' ? 'ADMIN' : 'USER',
                firebaseUid: u.firebaseUid,
              };
              next();
              return;
            }
          }
        } catch {
          // Invalid bearer token falls through to 401
        }
      }
    }

    res.status(401).json({ error: 'Authentication required. Please sign in.' });
  } catch (error) {
    console.error('Authentication middleware error:', error);
    res.status(500).json({ error: 'Authentication check failed.' });
  }
}

export function requireAdmin(
  req: AuthRequest,
  res: Response,
  next: NextFunction
): void {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (req.user.role !== 'ADMIN') {
    res
      .status(403)
      .json({ error: 'Forbidden: Administrator privileges are required.' });
    return;
  }
  next();
}
