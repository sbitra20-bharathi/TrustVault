import crypto from 'crypto';
import bcrypt from 'bcryptjs';

export const BCRYPT_ROUNDS = 12;
export const GENESIS_HASH = '0'.repeat(64);

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isValidUuid(value: string): boolean {
  return typeof value === 'string' && UUID_REGEX.test(value);
}

export async function hashPassword(plainPassword: string): Promise<string> {
  return bcrypt.hash(plainPassword, BCRYPT_ROUNDS);
}

export async function verifyPassword(
  plainPassword: string,
  passwordHash: string
): Promise<boolean> {
  return bcrypt.compare(plainPassword, passwordHash);
}

export function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

export function hashSessionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function sha256Buffer(buffer: Buffer): string {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj).sort();
  const pairs = sortedKeys.map(
    (key) => `${JSON.stringify(key)}:${canonicalJson(obj[key])}`
  );
  return `{${pairs.join(',')}}`;
}

export interface AuditHashInput {
  id: string;
  actorUserId: string;
  action: string;
  documentId: string | null;
  targetUserId: string | null;
  metadata: Record<string, unknown>;
  timestampIso: string;
  previousHash: string;
}

export function computeAuditEntryHash(entry: AuditHashInput): string {
  const payload = [
    entry.id,
    entry.actorUserId,
    entry.action,
    entry.documentId ?? '',
    entry.targetUserId ?? '',
    canonicalJson(entry.metadata ?? {}),
    entry.timestampIso,
    entry.previousHash,
  ].join('|');

  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}
