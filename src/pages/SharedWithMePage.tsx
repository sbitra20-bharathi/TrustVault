import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Eye, Trash2, Users } from 'lucide-react';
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

export function SharedWithMePage() {
  const { user } = useAuth();
  const [docs, setDocs] = useState<DocumentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [removeTarget, setRemoveTarget] = useState<DocumentItem | null>(null);
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const loadShared = useCallback(async () => {
    try {
      const res = await api.get<{ documents: DocumentItem[] }>('/documents/shared');
      setDocs(res.data.documents);
      setError(null);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load shared documents.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    void loadShared();

    const handleFocus = () => {
      if (document.visibilityState === 'visible') {
        void loadShared();
      }
    };

    window.addEventListener('focus', handleFocus);
    document.addEventListener('visibilitychange', handleFocus);
    return () => {
      window.removeEventListener('focus', handleFocus);
      document.removeEventListener('visibilitychange', handleFocus);
    };
  }, [user?.id, loadShared]);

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
      setError(getApiErrorMessage(err, 'Download denied or failed.'));
      void loadShared();
    }
  };

  const handleConfirmRemove = async () => {
    if (!removeTarget) return;
    setError(null);
    setSuccess(null);
    setRemoving(true);
    try {
      await api.delete(`/documents/shared/${removeTarget.id}`);
      setDocs((prev) => prev.filter((item) => item.id !== removeTarget.id));
      setSuccess(
        `Removed "${removeTarget.title}" from your shared documents. The original owner's document was not deleted.`
      );
      setRemoveTarget(null);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to remove shared document.'));
      void loadShared();
    } finally {
      setRemoving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-end">
        <div>
          <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
            Shared With Me
          </h2>
          <p className="mt-1 text-[13.5px] text-slate-500">
            Documents other users have shared with your account. Permissions are
            enforced strictly by the backend on every request.
          </p>
        </div>
        {!loading && docs.length > 0 && (
          <p className="font-mono text-xs text-slate-500 tabular-nums">
            {docs.length} {docs.length === 1 ? 'document' : 'documents'}
          </p>
        )}
      </div>

      {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}
      {success && (
        <Alert variant="success" message={success} onDismiss={() => setSuccess(null)} />
      )}

      <div className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        {loading ? (
          <div className="divide-y divide-slate-100 px-5 py-3">
            {[1, 2, 3].map((n) => (
              <div key={n} className="flex items-center justify-between py-3">
                <div className="h-4 w-56 animate-pulse rounded bg-slate-100" />
                <div className="h-4 w-28 animate-pulse rounded bg-slate-100" />
              </div>
            ))}
          </div>
        ) : docs.length === 0 ? (
          <EmptyState
            icon={Users}
            title="No documents have been shared with you yet"
            description="When an owner grants you VIEW or DOWNLOAD access, those files will appear here immediately."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-slate-200/80 bg-slate-50/70 text-[12px] font-medium text-slate-500">
                  <th className="px-5 py-2.5 font-medium">Document</th>
                  <th className="px-5 py-2.5 font-medium">Owner</th>
                  <th className="px-5 py-2.5 font-medium">Permission</th>
                  <th className="px-5 py-2.5 text-right font-medium">Size</th>
                  <th className="px-5 py-2.5 font-medium">Granted</th>
                  <th className="px-5 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {docs.map((doc) => (
                  <tr
                    key={doc.id}
                    className="transition-colors duration-100 hover:bg-slate-50/70"
                  >
                    <td className="px-5 py-3">
                      <Link
                        to={`/documents/${doc.id}?view=1`}
                        className="font-medium text-[#0B1220] transition-colors hover:text-[#1D4ED8] hover:underline"
                      >
                        {doc.title}
                      </Link>
                      <p className="mt-0.5 text-xs text-slate-500">
                        {doc.originalFilename}
                      </p>
                    </td>
                    <td className="px-5 py-3">
                      <p className="font-medium text-[#0B1220]">{doc.owner?.name}</p>
                      <p className="text-xs text-slate-500">{doc.owner?.email}</p>
                    </td>
                    <td className="px-5 py-3 whitespace-nowrap">
                      {doc.permission === 'DOWNLOAD' ? (
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#1D4ED8]">
                          <Download className="h-3.5 w-3.5" />
                          View & Download
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700">
                          <Eye className="h-3.5 w-3.5 text-slate-400" />
                          View Only
                        </span>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right font-mono text-xs text-slate-600 tabular-nums">
                      {formatBytes(doc.sizeBytes)}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {doc.sharedAt ? formatDateTime(doc.sharedAt) : '—'}
                    </td>
                    <td className="px-5 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Link
                          to={`/documents/${doc.id}?view=1`}
                          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors duration-150 hover:border-slate-400 hover:bg-slate-50 whitespace-nowrap"
                        >
                          <Eye className="h-3.5 w-3.5 text-slate-500" />
                          View
                        </Link>
                        {doc.permission === 'DOWNLOAD' && (
                          <button
                            type="button"
                            onClick={() => handleDownload(doc)}
                            className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-2.5 py-1.5 text-xs font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] whitespace-nowrap"
                          >
                            <Download className="h-3.5 w-3.5" />
                            Download
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setRemoveTarget(doc)}
                          title="Remove from my shared documents"
                          className="inline-flex items-center gap-1.5 rounded-md border border-red-200 bg-white px-2.5 py-1.5 text-xs font-medium text-red-700 transition-colors duration-150 hover:bg-red-50 whitespace-nowrap"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Remove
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
        open={Boolean(removeTarget)}
        title="Remove Shared Document?"
        description={
          removeTarget
            ? `Remove "${removeTarget.title}" from your Shared With Me list? You will no longer be able to access this document unless the owner shares it with you again.`
            : ''
        }
        details={
          removeTarget?.owner?.name
            ? `This only removes the document from your shared list. The original document owned by ${removeTarget.owner.name} will remain intact.`
            : 'This only removes the document from your shared list and will not delete the original owner document.'
        }
        confirmLabel="Remove Document"
        loading={removing}
        onConfirm={handleConfirmRemove}
        onCancel={() => setRemoveTarget(null)}
      />
    </div>
  );
}
