import axios from 'axios';

export const api = axios.create({
  baseURL: '/api',
  withCredentials: true,
  headers: {
    'X-Requested-With': 'TrustVault',
  },
});

export function getApiErrorMessage(err: unknown, fallback = 'Something went wrong.'): string {
  if (axios.isAxiosError(err)) {
    const raw = err.response?.data;
    if (raw instanceof ArrayBuffer) {
      try {
        const parsed = JSON.parse(new TextDecoder('utf-8').decode(raw)) as {
          error?: string;
        };
        if (parsed?.error) return parsed.error;
      } catch {
        // Ignore non-JSON binary error payload
      }
    }
    const data = raw as { error?: string } | undefined;
    if (data?.error) return data.error;
    if (err.response?.status === 401) return 'Your session has expired. Please sign in again.';
    if (err.response?.status === 403) return 'You do not have permission to perform this action.';
    if (err.response?.status === 404) return 'The requested resource was not found.';
  }
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export interface UserProfile {
  id: string;
  name: string;
  email: string;
  role: 'USER' | 'ADMIN';
  hasPassword: boolean;
  hasGoogleAuth: boolean;
  createdAt: string;
}

export interface DocumentItem {
  id: string;
  ownerId: string;
  title: string;
  description: string;
  originalFilename: string;
  mimeType: string;
  extension: string;
  sizeBytes: number;
  storageProvider: 's3' | 'postgres' | 'local';
  contentSha256: string;
  createdAt: string;
  updatedAt: string;
  activeShareCount?: number;
  permission?: 'VIEW' | 'DOWNLOAD';
  sharedAt?: string;
  owner?: { id: string; name: string; email: string };
  effectivePermission?: 'OWNER' | 'ADMIN' | 'VIEW' | 'DOWNLOAD';
  isOwner?: boolean;
  canManage?: boolean;
  canDownload?: boolean;
}

export interface PermissionEntry {
  id: string;
  userId: string;
  userName: string;
  userEmail: string;
  permission: 'VIEW' | 'DOWNLOAD';
  createdAt: string;
  updatedAt: string;
  revokedAt: string | null;
}

export interface AuditEntry {
  id: string;
  sequenceNumber: number;
  actorUserId: string;
  actorName: string;
  actorEmail: string;
  action: 'LOGIN' | 'UPLOAD' | 'SHARE' | 'REVOKE' | 'VIEW' | 'DOWNLOAD' | 'DELETE';
  documentId: string | null;
  documentTitle: string | null;
  targetUserId: string | null;
  targetUserName?: string | null;
  targetUserEmail?: string | null;
  metadata: Record<string, unknown>;
  timestampIso: string;
  previousHash: string;
  currentHash: string;
}

export interface ChainVerification {
  valid: boolean;
  totalChecked: number;
  brokenAtIndex: number | null;
  brokenEntryId: string | null;
  reason: string | null;
  latestHash: string | null;
  verifiedAt: string;
}

export async function requestPasswordResetOtp(
  email: string
): Promise<{ message: string }> {
  const res = await api.post<{ message: string }>('/auth/forgot-password', { email });
  return res.data;
}

export async function verifyPasswordResetOtp(
  email: string,
  otp: string
): Promise<{ verified: boolean; resetToken: string; message: string }> {
  const res = await api.post<{
    verified: boolean;
    resetToken: string;
    message: string;
  }>('/auth/verify-reset-otp', { email, otp });
  return res.data;
}

export async function verifyGoogleRecoveryIdentity(
  email: string,
  idToken: string
): Promise<{ verified: boolean; resetToken: string; message: string }> {
  const res = await api.post<{
    verified: boolean;
    resetToken: string;
    message: string;
  }>('/auth/forgot-password/verify-google', { email, idToken });
  return res.data;
}

export async function confirmPasswordReset(
  resetToken: string,
  newPassword: string,
  confirmPassword: string
): Promise<{ message: string }> {
  const res = await api.post<{ message: string }>('/auth/reset-password', {
    resetToken,
    newPassword,
    confirmPassword,
  });
  return res.data;
}
