export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDateTime(iso: string): string {
  try {
    const d = new Date(iso);
    return new Intl.DateTimeFormat('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    }).format(d);
  } catch {
    return iso;
  }
}

export function formatShortHash(hash: string): string {
  if (!hash || hash.length < 16) return hash || '';
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`;
}

export function formatActionLabel(action: string): string {
  const labels: Record<string, string> = {
    LOGIN: 'Sign In',
    UPLOAD: 'Upload',
    SHARE: 'Grant Access',
    REVOKE: 'Revoke Access',
    VIEW: 'View Document',
    DOWNLOAD: 'Download',
    DELETE: 'Delete Document',
  };
  return labels[action] || action;
}

export function getActionTextColor(action: string): string {
  switch (action) {
    case 'UPLOAD':
    case 'SHARE':
      return 'text-blue-700';
    case 'REVOKE':
    case 'DELETE':
      return 'text-red-700';
    case 'DOWNLOAD':
      return 'text-amber-700';
    case 'LOGIN':
    case 'VIEW':
      return 'text-emerald-700';
    default:
      return 'text-slate-700';
  }
}
