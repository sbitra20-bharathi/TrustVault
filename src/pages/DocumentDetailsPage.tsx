import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import mammoth from 'mammoth';
import {
  ArrowLeft,
  Download,
  Eye,
  History,
  Share2,
  Trash2,
  UserX,
} from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { PdfCanvasViewer } from '../components/PdfCanvasViewer.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import {
  api,
  getApiErrorMessage,
  type AuditEntry,
  type DocumentItem,
  type PermissionEntry,
} from '../services/api.ts';
import {
  formatActionLabel,
  formatBytes,
  formatDateTime,
  formatShortHash,
  getActionTextColor,
} from '../utils/formatters.ts';

function extractReadableLegacyDocText(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunks: string[] = [];
  let current = '';

  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) {
      current += String.fromCharCode(b);
    } else {
      if (current.trim().length >= 24) {
        chunks.push(current.trim());
      }
      current = '';
    }
  }
  if (current.trim().length >= 24) {
    chunks.push(current.trim());
  }

  return chunks.join('\n\n').slice(0, 50000).trim();
}

export function DocumentDetailsPage() {
  const { id } = useParams<{ id: string }>();
  const { user } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const justUploaded = Boolean(
    (location.state as { justUploaded?: boolean } | null)?.justUploaded
  );

  const [doc, setDoc] = useState<DocumentItem | null>(null);
  const [permissions, setPermissions] = useState<PermissionEntry[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(
    justUploaded ? 'Document uploaded privately and recorded in the audit log.' : null
  );

  const autoViewRequested = new URLSearchParams(location.search).get('view') === '1';

  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewText, setPreviewText] = useState<string | null>(null);
  const [previewPdfBytes, setPreviewPdfBytes] = useState<Uint8Array | null>(null);
  const [previewMessage, setPreviewMessage] = useState<string | null>(null);
  const autoLoadedKeyRef = useRef<string | null>(null);

  const [shareEmail, setShareEmail] = useState('');
  const [shareLevel, setShareLevel] = useState<'VIEW' | 'DOWNLOAD'>('VIEW');
  const [sharing, setSharing] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [confirmRemoveShared, setConfirmRemoveShared] = useState(false);
  const [removingShared, setRemovingShared] = useState(false);

  const clearPreviewFromMemory = useCallback(() => {
    setPreviewText(null);
    setPreviewPdfBytes(null);
    setPreviewMessage(null);
  }, []);

  const loadDetails = useCallback(async () => {
    if (!id) return;
    setError(null);
    try {
      const res = await api.get<{
        document: DocumentItem;
        permissions: PermissionEntry[];
      }>(`/documents/${id}`);
      setDoc(res.data.document);
      setPermissions(res.data.permissions || []);

      if (res.data.document.canManage) {
        const auditRes = await api.get<{ logs: AuditEntry[] }>(
          `/documents/${id}/audit`
        );
        setAuditLogs(auditRes.data.logs || []);
      } else {
        setAuditLogs([]);
      }
    } catch (err) {
      clearPreviewFromMemory();
      setPermissions([]);
      setAuditLogs([]);
      setError(getApiErrorMessage(err, 'Unable to load document details.'));
      setDoc(null);
    } finally {
      setLoading(false);
    }
  }, [id, clearPreviewFromMemory]);

  useEffect(() => {
    setLoading(true);
    setDoc(null);
    setPermissions([]);
    setAuditLogs([]);
    setConfirmDelete(false);
    setConfirmRemoveShared(false);
    clearPreviewFromMemory();
    autoLoadedKeyRef.current = null;
    void loadDetails();
  }, [id, user?.id, loadDetails, clearPreviewFromMemory]);

  const verifyActiveAccess = useCallback(async (): Promise<boolean> => {
    if (!id) return false;
    try {
      const res = await api.get<{
        document: DocumentItem;
        permissions: PermissionEntry[];
      }>(`/documents/${id}`);
      setDoc(res.data.document);
      setPermissions(res.data.permissions || []);
      return true;
    } catch (err) {
      clearPreviewFromMemory();
      setDoc(null);
      setPermissions([]);
      setAuditLogs([]);
      setError(
        getApiErrorMessage(
          err,
          'Your access to this document has been revoked or denied.'
        )
      );
      return false;
    }
  }, [id, clearPreviewFromMemory]);

  useEffect(() => {
    if (!doc) return;

    const handleVisibilityOrFocus = () => {
      if (document.visibilityState === 'visible') {
        void verifyActiveAccess();
      }
    };

    window.addEventListener('focus', handleVisibilityOrFocus);
    document.addEventListener('visibilitychange', handleVisibilityOrFocus);

    let intervalId: number | undefined;
    if (!doc.isOwner) {
      intervalId = window.setInterval(() => {
        if (document.visibilityState === 'visible') {
          void verifyActiveAccess();
        }
      }, 10000);
    }

    return () => {
      window.removeEventListener('focus', handleVisibilityOrFocus);
      document.removeEventListener('visibilitychange', handleVisibilityOrFocus);
      if (intervalId !== undefined) {
        window.clearInterval(intervalId);
      }
    };
  }, [doc, verifyActiveAccess]);

  useEffect(() => {
    const hasOpenPreview = Boolean(previewPdfBytes || previewText !== null);
    if (!doc || doc.canDownload || !hasOpenPreview) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [doc, previewPdfBytes, previewText]);

  const loadPreviewForDocument = useCallback(
    async (targetDoc: DocumentItem) => {
      setError(null);
      setPreviewLoading(true);
      clearPreviewFromMemory();

      try {
        const res = await api.get<ArrayBuffer>(
          `/documents/${targetDoc.id}/view`,
          {
            responseType: 'arraybuffer',
          }
        );
        const arrayBuffer = res.data;

        if (targetDoc.extension === '.txt') {
          const text = new TextDecoder('utf-8').decode(arrayBuffer);
          setPreviewText(text);
        } else if (targetDoc.extension === '.pdf') {
          setPreviewPdfBytes(new Uint8Array(arrayBuffer));
        } else if (targetDoc.extension === '.docx') {
          const extracted = await mammoth.extractRawText({ arrayBuffer });
          setPreviewText(
            extracted.value.trim() ||
              '(Document contains no extractable plain text.)'
          );
        } else if (targetDoc.extension === '.doc') {
          const extracted = extractReadableLegacyDocText(arrayBuffer);
          if (extracted) {
            setPreviewText(extracted);
          } else {
            setPreviewMessage(
              `Authenticated inline stream verified (${formatBytes(arrayBuffer.byteLength)}). Legacy DOC binary content could not be rendered as plain text${targetDoc.canDownload ? ' — use Download above to open locally.' : '.'}`
            );
          }
        } else {
          setPreviewMessage(
            `Authenticated inline stream verified (${formatBytes(arrayBuffer.byteLength)}).`
          );
        }

        if (targetDoc.canManage) {
          const auditRes = await api.get<{ logs: AuditEntry[] }>(
            `/documents/${targetDoc.id}/audit`
          );
          setAuditLogs(auditRes.data.logs || []);
        }
      } catch (err) {
        clearPreviewFromMemory();
        const status = (err as { response?: { status?: number } })?.response?.status;
        if (status === 403 || status === 404) {
          setDoc(null);
          setPermissions([]);
          setAuditLogs([]);
        }
        setError(getApiErrorMessage(err, 'Unable to view document content.'));
      } finally {
        setPreviewLoading(false);
      }
    },
    [clearPreviewFromMemory]
  );

  useEffect(() => {
    if (!doc) return;
    const loadKey = `${user?.id || 'anon'}:${doc.id}`;
    if (
      (autoViewRequested || !doc.isOwner) &&
      autoLoadedKeyRef.current !== loadKey
    ) {
      autoLoadedKeyRef.current = loadKey;
      void loadPreviewForDocument(doc);
    }
  }, [doc, user?.id, autoViewRequested, loadPreviewForDocument]);

  const handleLoadPreview = () => {
    if (!doc) return;
    void loadPreviewForDocument(doc);
  };

  const handleDownload = async () => {
    if (!doc) return;
    setError(null);
    try {
      const res = await api.get(`/documents/${doc.id}/download`, {
        responseType: 'blob',
      });
      const blobUrl = URL.createObjectURL(res.data as Blob);
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = doc.originalFilename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1500);

      if (doc.canManage) {
        const auditRes = await api.get<{ logs: AuditEntry[] }>(
          `/documents/${doc.id}/audit`
        );
        setAuditLogs(auditRes.data.logs || []);
      }
    } catch (err) {
      const status = (err as { response?: { status?: number } })?.response?.status;
      if (status === 403 || status === 404) {
        void verifyActiveAccess();
      }
      setError(getApiErrorMessage(err, 'Download denied.'));
    }
  };

  const handleQuickShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!doc) return;
    setError(null);
    setSuccess(null);
    setSharing(true);
    try {
      await api.post(`/documents/${doc.id}/share`, {
        email: shareEmail.trim(),
        permission: shareLevel,
      });
      setSuccess(`Granted ${shareLevel} access to ${shareEmail.trim()}.`);
      setShareEmail('');
      await loadDetails();
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to share document.'));
    } finally {
      setSharing(false);
    }
  };

  const handleRevoke = async (entry: PermissionEntry) => {
    if (!doc) return;
    setError(null);
    setSuccess(null);
    try {
      await api.post(`/documents/${doc.id}/revoke`, {
        targetUserId: entry.userId,
      });
      setSuccess(`Revoked access for ${entry.userEmail} immediately.`);
      await loadDetails();
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to revoke permission.'));
    }
  };

  const handleDelete = async () => {
    if (!doc) return;
    setError(null);
    setDeleting(true);
    try {
      await api.delete(`/documents/${doc.id}`);
      navigate('/documents', { replace: true });
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to delete document.'));
      setDeleting(false);
      setConfirmDelete(false);
    }
  };

  const handleRemoveShared = async () => {
    if (!doc) return;
    setError(null);
    setRemovingShared(true);
    try {
      await api.delete(`/documents/shared/${doc.id}`);
      navigate('/shared', { replace: true });
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to remove shared document.'));
      setRemovingShared(false);
      setConfirmRemoveShared(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <div className="h-7 w-64 animate-pulse rounded bg-slate-200/80" />
        <div className="h-44 animate-pulse rounded-lg border border-slate-200/90 bg-white" />
      </div>
    );
  }

  if (!doc) {
    return (
      <div className="space-y-4">
        <Link
          to="/shared"
          className="inline-flex items-center gap-1.5 text-[13px] font-medium text-slate-600 transition-colors hover:text-[#0B1220]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Shared With Me
        </Link>
        <Alert
          variant="error"
          message={error || 'Document not found or access denied.'}
        />
      </div>
    );
  }

  const activePermissions = permissions.filter((p) => !p.revokedAt);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <Link
            to={doc.isOwner ? '/documents' : '/shared'}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 transition-colors hover:text-[#0B1220]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            {doc.isOwner ? 'My Documents' : 'Shared With Me'}
          </Link>
          <h2 className="mt-1.5 font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
            {doc.title}
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            {doc.originalFilename} · {formatBytes(doc.sizeBytes)} ·{' '}
            {doc.extension.replace('.', '').toUpperCase()} · Access:{' '}
            <span className="font-medium text-[#0B1220]">
              {doc.effectivePermission}
            </span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleLoadPreview}
            disabled={previewLoading}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-[13px] font-medium text-slate-700 transition-colors duration-150 hover:border-slate-400 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap"
          >
            <Eye className="h-3.5 w-3.5 text-slate-500" />
            {previewLoading ? 'Streaming…' : 'View Document'}
          </button>

          {doc.canDownload && (
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-3.5 py-2 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Download
            </button>
          )}

          {doc.canManage && (
            <button
              type="button"
              onClick={() => setConfirmDelete(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-red-200 bg-white px-3 py-2 text-[13px] font-medium text-red-700 transition-colors duration-150 hover:bg-red-50 whitespace-nowrap"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Delete
            </button>
          )}

          {!doc.isOwner && !doc.canManage && (
            <button
              type="button"
              onClick={() => setConfirmRemoveShared(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-red-200 bg-white px-3 py-2 text-[13px] font-medium text-red-700 transition-colors duration-150 hover:bg-red-50 whitespace-nowrap"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Remove from Shared
            </button>
          )}
        </div>
      </div>

      {error && (
        <Alert variant="error" message={error} onDismiss={() => setError(null)} />
      )}
      {success && (
        <Alert
          variant="success"
          message={success}
          onDismiss={() => setSuccess(null)}
        />
      )}

      {/* Structured Metadata Panel */}
      <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        <dl className="grid grid-cols-1 divide-y divide-slate-200/80 text-[13.5px] sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
          <div className="px-5 py-4">
            <dt className="text-xs font-medium text-slate-500">Document UUID</dt>
            <dd className="mt-1 break-all font-mono text-xs text-[#0B1220]">
              {doc.id}
            </dd>
          </div>
          <div className="px-5 py-4">
            <dt className="text-xs font-medium text-slate-500">Owner</dt>
            <dd className="mt-1 font-medium text-[#0B1220]">
              {doc.owner?.name}
              <span className="block text-xs font-normal text-slate-500">
                {doc.owner?.email}
              </span>
            </dd>
          </div>
          <div className="px-5 py-4">
            <dt className="text-xs font-medium text-slate-500">Uploaded At</dt>
            <dd className="mt-1 font-mono text-xs text-[#0B1220] tabular-nums">
              {formatDateTime(doc.createdAt)}
            </dd>
          </div>
          <div className="px-5 py-4">
            <dt className="text-xs font-medium text-slate-500">
              Content SHA-256
            </dt>
            <dd className="mt-1 font-mono text-xs text-slate-700">
              {formatShortHash(doc.contentSha256)}
            </dd>
          </div>
        </dl>
        {doc.description && (
          <p className="border-t border-slate-200/80 px-5 py-3.5 text-[13.5px] leading-relaxed text-slate-600">
            {doc.description}
          </p>
        )}
      </section>

      {/* Inline Document Viewer */}
      <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 px-5 py-3.5">
          <div>
            <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
              Authenticated Document Viewer
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              Rendered in-app from an authenticated server stream with no public
              URLs and no-store headers. Each view records one audit entry.
            </p>
          </div>
          {!doc.canDownload && (
            <span className="text-xs font-medium text-amber-700">
              View-only mode · Downloads disabled
            </span>
          )}
        </div>

        <div className="p-5">
          {previewLoading ? (
            <div className="flex items-center justify-center py-14 text-[13px] text-slate-500">
              Streaming authenticated document from private storage…
            </div>
          ) : previewText !== null ? (
            <pre
              className={`max-h-[560px] overflow-auto rounded-lg border border-slate-200 bg-slate-50/80 p-5 font-mono text-xs leading-relaxed text-slate-800 whitespace-pre-wrap ${
                !doc.canDownload ? 'select-none' : ''
              }`}
              onContextMenu={(e) => {
                if (!doc.canDownload) e.preventDefault();
              }}
            >
              {previewText}
            </pre>
          ) : previewPdfBytes ? (
            <PdfCanvasViewer
              data={previewPdfBytes}
              title={doc.title}
              canDownload={Boolean(doc.canDownload)}
              onBeforePageChange={doc.isOwner ? undefined : verifyActiveAccess}
            />
          ) : previewMessage ? (
            <p className="text-[13.5px] text-slate-700">{previewMessage}</p>
          ) : (
            <div className="py-10 text-center">
              <p className="text-[13.5px] text-slate-500">
                Click{' '}
                <span className="font-medium text-[#0B1220]">View Document</span>{' '}
                above to fetch and inspect this file through the authorized
                backend stream.
              </p>
            </div>
          )}
        </div>
      </section>

      {/* Owner-Only Sharing & Audit Panels */}
      {doc.canManage && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <section className="h-fit rounded-lg border border-slate-200/90 bg-white p-5 shadow-[0_1px_2px_rgba(11,18,32,0.03)] lg:col-span-5">
            <div className="flex items-center gap-2 border-b border-slate-200/80 pb-3">
              <Share2 className="h-4 w-4 text-slate-400" />
              <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
                Access Control
              </h3>
            </div>

            <form onSubmit={handleQuickShare} className="mt-4 space-y-3">
              <input
                type="email"
                required
                value={shareEmail}
                onChange={(e) => setShareEmail(e.target.value)}
                placeholder="Recipient registered email"
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-[13px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
              />
              <div className="flex items-center gap-2">
                <select
                  value={shareLevel}
                  onChange={(e) =>
                    setShareLevel(e.target.value as 'VIEW' | 'DOWNLOAD')
                  }
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-2 text-[13px] text-[#0B1220] transition-colors hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
                >
                  <option value="VIEW">VIEW only</option>
                  <option value="DOWNLOAD">DOWNLOAD</option>
                </select>
                <button
                  type="submit"
                  disabled={sharing}
                  className="flex-1 rounded-md bg-[#1D4ED8] px-3.5 py-2 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:opacity-60"
                >
                  {sharing ? 'Sharing…' : 'Grant Access'}
                </button>
              </div>
            </form>

            <div className="mt-5 border-t border-slate-200/80 pt-4">
              <p className="text-xs font-medium text-slate-500">
                Active recipients ({activePermissions.length})
              </p>
              {activePermissions.length === 0 ? (
                <p className="mt-2 text-xs text-slate-500">
                  Private document — not shared with anyone.
                </p>
              ) : (
                <ul className="mt-2 divide-y divide-slate-100">
                  {activePermissions.map((entry) => (
                    <li
                      key={entry.id}
                      className="flex items-center justify-between gap-2 py-2.5 text-xs"
                    >
                      <div className="min-w-0">
                        <p className="truncate font-medium text-[#0B1220]">
                          {entry.userEmail}
                        </p>
                        <p className="text-slate-500">{entry.permission}</p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleRevoke(entry)}
                        className="inline-flex items-center gap-1 rounded-md border border-red-200 bg-white px-2.5 py-1 font-medium text-red-700 transition-colors hover:bg-red-50 whitespace-nowrap"
                      >
                        <UserX className="h-3 w-3" />
                        Revoke
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>

          <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)] lg:col-span-7">
            <div className="flex items-center justify-between border-b border-slate-200/80 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <History className="h-4 w-4 text-slate-400" />
                <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
                  Document Audit Trail
                </h3>
              </div>
              <span className="font-mono text-xs text-slate-500 tabular-nums">
                {auditLogs.length} events
              </span>
            </div>

            {auditLogs.length === 0 ? (
              <p className="p-5 text-[13px] text-slate-500">No events recorded.</p>
            ) : (
              <div className="max-h-96 overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200/80 bg-slate-50/70 text-slate-500">
                      <th className="px-4 py-2.5 font-medium">Seq</th>
                      <th className="px-4 py-2.5 font-medium">Action</th>
                      <th className="px-4 py-2.5 font-medium">Actor</th>
                      <th className="px-4 py-2.5 font-medium">Time</th>
                      <th className="px-4 py-2.5 text-right font-medium">Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {auditLogs.map((log) => (
                      <tr
                        key={log.id}
                        className="transition-colors duration-100 hover:bg-slate-50/70"
                      >
                        <td className="px-4 py-2.5 font-mono text-slate-500 tabular-nums">
                          #{log.sequenceNumber}
                        </td>
                        <td
                          className={`px-4 py-2.5 font-medium ${getActionTextColor(
                            log.action
                          )}`}
                        >
                          {formatActionLabel(log.action)}
                          {log.targetUserEmail && (
                            <span className="block font-normal text-slate-500">
                              Target: {log.targetUserEmail}
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2.5 text-slate-700">
                          {log.actorEmail}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                          {formatDateTime(log.timestampIso)}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-slate-500">
                          {formatShortHash(log.currentHash)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      <ConfirmDialog
        open={confirmDelete}
        title="Delete Document?"
        description={`Permanently delete "${doc.title}"? This action cannot be undone.`}
        details={
          activePermissions.length > 0
            ? `Access will be immediately revoked for all ${activePermissions.length} active ${activePermissions.length === 1 ? 'recipient' : 'recipients'}, and old links or API requests will be rejected. Audit history remains preserved.`
            : 'The document binary will be permanently removed and old links or API requests will be rejected. Audit history remains preserved.'
        }
        confirmLabel="Delete Document"
        loading={deleting}
        onConfirm={handleDelete}
        onCancel={() => setConfirmDelete(false)}
      />

      <ConfirmDialog
        open={confirmRemoveShared}
        title="Remove Shared Document?"
        description={`Remove "${doc.title}" from your Shared With Me list? You will lose access unless the owner shares it again.`}
        details={
          doc.owner?.name
            ? `This only removes the document from your shared list. The original document owned by ${doc.owner.name} will remain untouched.`
            : 'This only removes the document from your shared list and will not delete the original owner document.'
        }
        confirmLabel="Remove Document"
        loading={removingShared}
        onConfirm={handleRemoveShared}
        onCancel={() => setConfirmRemoveShared(false)}
      />
    </div>
  );
}
