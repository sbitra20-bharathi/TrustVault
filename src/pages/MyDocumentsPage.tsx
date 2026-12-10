import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Download,
  Eye,
  FileText,
  Search,
  Share2,
  Trash2,
  Upload,
} from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { EmptyState } from '../components/EmptyState.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import {
  api,
  getApiErrorMessage,
  type DocumentItem,
} from '../services/api.ts';
import { formatBytes, formatDateTime } from '../utils/formatters.ts';

export function MyDocumentsPage() {
  const { user } = useAuth();
  const [docs, setDocs] = useState<DocumentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<DocumentItem | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const loadDocuments = useCallback(async () => {
    try {
      const res = await api.get<{ documents: DocumentItem[] }>('/documents/mine');
      setDocs(res.data.documents);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load your documents.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    void loadDocuments();

    const handleFocus = () => {
      if (document.visibilityState === 'visible') {
        void loadDocuments();
      }
    };

    window.addEventListener('focus', handleFocus);
    document.addEventListener('visibilitychange', handleFocus);
    return () => {
      window.removeEventListener('focus', handleFocus);
      document.removeEventListener('visibilitychange', handleFocus);
    };
  }, [user?.id, loadDocuments]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return docs;
    return docs.filter(
      (d) =>
        d.title.toLowerCase().includes(q) ||
        d.originalFilename.toLowerCase().includes(q) ||
        d.extension.toLowerCase().includes(q)
    );
  }, [docs, search]);

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setError(null);
    setSuccess(null);
    setDeleting(true);
    try {
      await api.delete(`/documents/${deleteTarget.id}`);
      setDocs((prev) => prev.filter((item) => item.id !== deleteTarget.id));
      const hadShares = Boolean(
        deleteTarget.activeShareCount && deleteTarget.activeShareCount > 0
      );
      setSuccess(
        hadShares
          ? `Deleted "${deleteTarget.title}" and revoked access for all recipients. Audit history remains preserved.`
          : `Deleted "${deleteTarget.title}". Audit history remains preserved.`
      );
      setDeleteTarget(null);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to delete document.'));
    } finally {
      setDeleting(false);
    }
  };

  const handleDownload = async (doc: DocumentItem) => {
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
    } catch (err) {
      setError(getApiErrorMessage(err, 'Download failed.'));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
            My Documents
          </h2>
          <p className="mt-1 text-[13.5px] text-slate-500">
            Files uploaded by you. Every document is private by default until explicitly shared.
          </p>
        </div>
        <Link
          to="/upload"
          className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-3.5 py-2 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] whitespace-nowrap shrink-0"
        >
          <Upload className="h-3.5 w-3.5" />
          Upload Document
        </Link>
      </div>

      {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}
      {success && (
        <Alert variant="success" message={success} onDismiss={() => setSuccess(null)} />
      )}

      <div className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        <div className="flex flex-col justify-between gap-3 border-b border-slate-200/80 px-5 py-3.5 sm:flex-row sm:items-center">
          <div className="relative w-full max-w-xs">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by title or filename…"
              className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-[13px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
            />
          </div>
          <p className="font-mono text-xs text-slate-500 tabular-nums">
            {filtered.length} {filtered.length === 1 ? 'document' : 'documents'}
          </p>
        </div>

        {loading ? (
          <div className="divide-y divide-slate-100 px-5 py-3">
            {[1, 2, 3].map((n) => (
              <div key={n} className="flex items-center justify-between py-3">
                <div className="h-4 w-56 animate-pulse rounded bg-slate-100" />
                <div className="h-4 w-28 animate-pulse rounded bg-slate-100" />
              </div>
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={FileText}
            title={
              docs.length === 0
                ? 'You have not uploaded any documents yet'
                : 'No documents match your filter'
            }
            description={
              docs.length === 0
                ? 'Upload PDF, DOC, DOCX, or TXT files into private storage.'
                : 'Try adjusting your search query.'
            }
            action={
              docs.length === 0 ? (
                <Link
                  to="/upload"
                  className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-3.5 py-2 text-[13px] font-medium text-white transition-colors hover:bg-[#1E40AF]"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Upload First Document
                </Link>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-slate-200/80 bg-slate-50/70 text-[12px] font-medium text-slate-500">
                  <th className="px-5 py-2.5 font-medium">Document</th>
                  <th className="px-5 py-2.5 font-medium">Type</th>
                  <th className="px-5 py-2.5 text-right font-medium">Size</th>
                  <th className="px-5 py-2.5 font-medium">Access</th>
                  <th className="px-5 py-2.5 font-medium">Uploaded</th>
                  <th className="px-5 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filtered.map((doc) => (
                  <tr
                    key={doc.id}
                    className="transition-colors duration-100 hover:bg-slate-50/70"
                  >
                    <td className="px-5 py-3">
                      <Link
                        to={`/documents/${doc.id}`}
                        className="font-medium text-[#0B1220] transition-colors hover:text-[#1D4ED8] hover:underline"
                      >
                        {doc.title}
                      </Link>
                      <p className="mt-0.5 text-xs text-slate-500">
                        {doc.originalFilename}
                      </p>
                    </td>
                    <td className="px-5 py-3 font-mono text-xs font-medium text-slate-600 uppercase">
                      {doc.extension.replace('.', '')}
                    </td>
                    <td className="px-5 py-3 text-right font-mono text-xs text-slate-600 tabular-nums">
                      {formatBytes(doc.sizeBytes)}
                    </td>
                    <td className="px-5 py-3 text-xs whitespace-nowrap">
                      {doc.activeShareCount && doc.activeShareCount > 0 ? (
                        <span className="font-medium text-[#1D4ED8] tabular-nums">
                          Shared · {doc.activeShareCount}
                        </span>
                      ) : (
                        <span className="text-slate-500">Private only</span>
                      )}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {formatDateTime(doc.createdAt)}
                    </td>
                    <td className="px-5 py-3 text-right">
                      <div className="inline-flex items-center gap-0.5">
                        <Link
                          to={`/documents/${doc.id}?view=1`}
                          title="View document"
                          aria-label={`View ${doc.title}`}
                          className="rounded-md p-1.5 text-slate-500 transition-colors duration-150 hover:bg-slate-100 hover:text-[#0B1220]"
                        >
                          <Eye className="h-4 w-4" />
                        </Link>
                        <Link
                          to={`/share/${doc.id}`}
                          title="Share document"
                          aria-label={`Share ${doc.title}`}
                          className="rounded-md p-1.5 text-slate-500 transition-colors duration-150 hover:bg-blue-50 hover:text-[#1D4ED8]"
                        >
                          <Share2 className="h-4 w-4" />
                        </Link>
                        <button
                          type="button"
                          onClick={() => handleDownload(doc)}
                          title="Download document"
                          aria-label={`Download ${doc.title}`}
                          className="rounded-md p-1.5 text-slate-500 transition-colors duration-150 hover:bg-slate-100 hover:text-[#0B1220]"
                        >
                          <Download className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(doc)}
                          title="Delete document"
                          aria-label={`Delete ${doc.title}`}
                          className="rounded-md p-1.5 text-slate-500 transition-colors duration-150 hover:bg-red-50 hover:text-red-600"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Document?"
        description={
          deleteTarget
            ? `Permanently delete "${deleteTarget.title}"? This action cannot be undone.`
            : ''
        }
        details={
          deleteTarget?.activeShareCount && deleteTarget.activeShareCount > 0
            ? `This document is currently shared with ${deleteTarget.activeShareCount} ${deleteTarget.activeShareCount === 1 ? 'recipient' : 'recipients'}. Deleting it will immediately revoke access for all recipients and block old links and API requests. Audit history remains preserved.`
            : 'The document binary will be permanently removed and old links or API requests will be rejected. Audit history remains preserved.'
        }
        confirmLabel="Delete Document"
        loading={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
