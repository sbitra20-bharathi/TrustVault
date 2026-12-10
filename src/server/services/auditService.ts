import crypto from 'crypto';
import { asc, desc, sql } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  auditLogs,
  type AuditLogRecord,
} from '../../db/schema.ts';
import {
  computeAuditEntryHash,
  GENESIS_HASH,
} from '../utils/crypto.ts';

export const AUDIT_ACTIONS = [
  'LOGIN',
  'UPLOAD',
  'SHARE',
  'REVOKE',
  'VIEW',
  'DOWNLOAD',
  'DELETE',
] as const;

export type AuditAction = (typeof AUDIT_ACTIONS)[number];

// Fixed PostgreSQL transaction-level advisory lock key to serialize hash-chain appends
const AUDIT_CHAIN_LOCK_ID = 74829103;

type DbExecutor = typeof db | Parameters<Parameters<typeof db.transaction>[0]>[0];

export interface AppendAuditParams {
  actorUserId: string;
  action: AuditAction;
  documentId?: string | null;
  targetUserId?: string | null;
  metadata?: Record<string, unknown>;
}

/**
 * Appends a single tamper-evident SHA-256 hash-chained audit entry.
 * Must be called inside a database transaction alongside the security mutation
 * so that action + audit log commit atomically.
 */
export async function appendAuditLog(
  tx: DbExecutor,
  params: AppendAuditParams
): Promise<AuditLogRecord> {
  // Serialize concurrent hash-chain appends within the transaction
  await tx.execute(sql`SELECT pg_advisory_xact_lock(${AUDIT_CHAIN_LOCK_ID})`);

  const latestRows = await tx
    .select({ currentHash: auditLogs.currentHash })
    .from(auditLogs)
    .orderBy(desc(auditLogs.sequenceNumber))
    .limit(1);

  const previousHash =
    latestRows.length > 0 ? latestRows[0].currentHash : GENESIS_HASH;

  const id = crypto.randomUUID();
  const timestampIso = new Date().toISOString();
  const metadata = params.metadata ?? {};
  const documentId = params.documentId ?? null;
  const targetUserId = params.targetUserId ?? null;

  const currentHash = computeAuditEntryHash({
    id,
    actorUserId: params.actorUserId,
    action: params.action,
    documentId,
    targetUserId,
    metadata,
    timestampIso,
    previousHash,
  });

  const [inserted] = await tx
    .insert(auditLogs)
    .values({
      id,
      actorUserId: params.actorUserId,
      action: params.action,
      documentId,
      targetUserId,
      metadata,
      timestampIso,
      previousHash,
      currentHash,
    })
    .returning();

  return inserted;
}

export interface ChainVerificationResult {
  valid: boolean;
  totalChecked: number;
  brokenAtIndex: number | null;
  brokenEntryId: string | null;
  reason: string | null;
  latestHash: string | null;
  verifiedAt: string;
}

export function verifyAuditChainEntries(
  entries: Pick<
    AuditLogRecord,
    | 'id'
    | 'sequenceNumber'
    | 'actorUserId'
    | 'action'
    | 'documentId'
    | 'targetUserId'
    | 'metadata'
    | 'timestampIso'
    | 'previousHash'
    | 'currentHash'
  >[]
): ChainVerificationResult {
  let expectedPreviousHash = GENESIS_HASH;
  let latestHash: string | null = null;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];

    if (entry.previousHash !== expectedPreviousHash) {
      return {
        valid: false,
        totalChecked: i + 1,
        brokenAtIndex: i,
        brokenEntryId: entry.id,
        reason: `Broken chain link at sequence #${entry.sequenceNumber}: expected previousHash ${expectedPreviousHash.slice(0, 12)}..., found ${entry.previousHash.slice(0, 12)}...`,
        latestHash,
        verifiedAt: new Date().toISOString(),
      };
    }

    const recomputed = computeAuditEntryHash({
      id: entry.id,
      actorUserId: entry.actorUserId,
      action: entry.action,
      documentId: entry.documentId,
      targetUserId: entry.targetUserId,
      metadata: (entry.metadata as Record<string, unknown>) ?? {},
      timestampIso: entry.timestampIso,
      previousHash: entry.previousHash,
    });

    if (entry.currentHash !== recomputed) {
      return {
        valid: false,
        totalChecked: i + 1,
        brokenAtIndex: i,
        brokenEntryId: entry.id,
        reason: `Tampered payload detected at sequence #${entry.sequenceNumber}: stored hash does not match recomputed SHA-256 digest.`,
        latestHash,
        verifiedAt: new Date().toISOString(),
      };
    }

    expectedPreviousHash = entry.currentHash;
    latestHash = entry.currentHash;
  }

  return {
    valid: true,
    totalChecked: entries.length,
    brokenAtIndex: null,
    brokenEntryId: null,
    reason: null,
    latestHash,
    verifiedAt: new Date().toISOString(),
  };
}

export async function verifyFullAuditChain(): Promise<ChainVerificationResult> {
  try {
    const entries = await db
      .select()
      .from(auditLogs)
      .orderBy(asc(auditLogs.sequenceNumber));
    return verifyAuditChainEntries(entries);
  } catch (error) {
    console.error('Audit chain verification query failed:', error);
    throw new Error('Failed to verify audit log hash chain.', { cause: error });
  }
}
