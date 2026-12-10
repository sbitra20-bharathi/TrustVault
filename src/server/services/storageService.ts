import crypto from 'crypto';
import fs from 'fs/promises';
import path from 'path';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { eq } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import { documentBlobs } from '../../db/schema.ts';

export type StorageProvider = 's3' | 'postgres' | 'local';

type DbExecutor = typeof db | Parameters<Parameters<typeof db.transaction>[0]>[0];

const PRIVATE_VAULT_ROOT = path.resolve(process.cwd(), 'private_vault_storage');

export function isS3Configured(): boolean {
  return Boolean(
    process.env.S3_BUCKET?.trim() &&
      process.env.S3_ACCESS_KEY_ID?.trim() &&
      process.env.S3_SECRET_ACCESS_KEY?.trim()
  );
}

function getVaultEncryptionKey(): Buffer | null {
  const raw = process.env.VAULT_ENCRYPTION_KEY?.trim();
  if (!raw) return null;
  if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
    throw new Error(
      'VAULT_ENCRYPTION_KEY must be a 64-character hexadecimal string (32 bytes for AES-256-GCM).'
    );
  }
  return Buffer.from(raw, 'hex');
}

let cachedS3Client: S3Client | null = null;

function getS3Client(): S3Client {
  if (!cachedS3Client) {
    cachedS3Client = new S3Client({
      region: process.env.S3_REGION || 'us-east-1',
      endpoint: process.env.S3_ENDPOINT || undefined,
      forcePathStyle: process.env.S3_FORCE_PATH_STYLE === 'true',
      credentials: {
        accessKeyId: process.env.S3_ACCESS_KEY_ID!,
        secretAccessKey: process.env.S3_SECRET_ACCESS_KEY!,
      },
    });
  }
  return cachedS3Client;
}

function resolveConfinedVaultPath(storageKey: string): string {
  const sanitizedKey = storageKey.replace(/^\/+/, '');
  const resolved = path.resolve(PRIVATE_VAULT_ROOT, sanitizedKey);
  if (!resolved.startsWith(PRIVATE_VAULT_ROOT + path.sep)) {
    throw new Error('Invalid storage key: path traversal blocked.');
  }
  return resolved;
}

export function buildPrivateStorageKey(
  ownerId: string,
  documentId: string,
  extension: string
): string {
  const cleanExt = extension.replace(/[^a-zA-Z0-9.]/g, '');
  return `vault/${ownerId}/${documentId}${cleanExt}`;
}

export function getStorageStatus(): {
  provider: StorageProvider;
  bucketConfigured: boolean;
  appEncryptionEnabled: boolean;
} {
  const s3Ready = isS3Configured();
  return {
    provider: s3Ready ? 's3' : 'postgres',
    bucketConfigured: s3Ready,
    appEncryptionEnabled: Boolean(process.env.VAULT_ENCRYPTION_KEY?.trim()),
  };
}

/**
 * Stores binary content in private S3 when configured.
 * When S3 credentials are absent, stores durably in PostgreSQL `document_blobs`
 * inside the caller's transaction (`tx`) so document metadata, file bytes,
 * and audit logs commit atomically with zero public URLs.
 */
export async function uploadToS3IfConfigured(params: {
  key: string;
  buffer: Buffer;
  contentType: string;
}): Promise<boolean> {
  if (!isS3Configured()) return false;

  const client = getS3Client();
  await client.send(
    new PutObjectCommand({
      Bucket: process.env.S3_BUCKET!,
      Key: params.key,
      Body: params.buffer,
      ContentType: params.contentType,
    })
  );
  return true;
}

export async function storePrivateBlobInDb(
  tx: DbExecutor,
  params: { documentId: string; buffer: Buffer }
): Promise<void> {
  const encKey = getVaultEncryptionKey();

  if (encKey) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', encKey, iv);
    const ciphertext = Buffer.concat([
      cipher.update(params.buffer),
      cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();

    await tx.insert(documentBlobs).values({
      documentId: params.documentId,
      content: ciphertext,
      encryptionMode: 'aes-256-gcm',
      encryptionIv: iv.toString('hex'),
      encryptionAuthTag: authTag.toString('hex'),
    });
    return;
  }

  await tx.insert(documentBlobs).values({
    documentId: params.documentId,
    content: params.buffer,
    encryptionMode: 'db_at_rest',
    encryptionIv: null,
    encryptionAuthTag: null,
  });
}

export async function readPrivateObject(params: {
  documentId: string;
  key: string;
  provider: string;
}): Promise<Buffer> {
  if (params.provider === 's3') {
    if (!isS3Configured()) {
      throw new Error('S3 storage credentials are not configured.');
    }
    const client = getS3Client();
    const response = await client.send(
      new GetObjectCommand({
        Bucket: process.env.S3_BUCKET!,
        Key: params.key,
      })
    );
    if (!response.Body) {
      throw new Error('Object body not found in private storage.');
    }
    const bytes = await response.Body.transformToByteArray();
    return Buffer.from(bytes);
  }

  if (params.provider === 'postgres') {
    const [blob] = await db
      .select()
      .from(documentBlobs)
      .where(eq(documentBlobs.documentId, params.documentId))
      .limit(1);

    if (!blob) {
      throw new Error('Document binary not found in private vault storage.');
    }

    if (blob.encryptionMode === 'aes-256-gcm') {
      const encKey = getVaultEncryptionKey();
      if (!encKey || !blob.encryptionIv || !blob.encryptionAuthTag) {
        throw new Error(
          'VAULT_ENCRYPTION_KEY is required to decrypt this document.'
        );
      }
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        encKey,
        Buffer.from(blob.encryptionIv, 'hex')
      );
      decipher.setAuthTag(Buffer.from(blob.encryptionAuthTag, 'hex'));
      return Buffer.concat([decipher.update(blob.content), decipher.final()]);
    }

    return Buffer.isBuffer(blob.content)
      ? blob.content
      : Buffer.from(blob.content);
  }

  // Legacy local private vault path (strictly confined)
  const targetPath = resolveConfinedVaultPath(params.key);
  return fs.readFile(targetPath);
}

export async function deletePrivateBlobInDb(
  tx: DbExecutor,
  documentId: string
): Promise<void> {
  await tx
    .delete(documentBlobs)
    .where(eq(documentBlobs.documentId, documentId));
}

export async function deleteExternalPrivateObject(params: {
  key: string;
  provider: string;
}): Promise<void> {
  if (params.provider === 's3') {
    if (!isS3Configured()) return;
    const client = getS3Client();
    await client.send(
      new DeleteObjectCommand({
        Bucket: process.env.S3_BUCKET!,
        Key: params.key,
      })
    );
    return;
  }

  if (params.provider === 'local') {
    const targetPath = resolveConfinedVaultPath(params.key);
    try {
      await fs.unlink(targetPath);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
    }
  }
}
