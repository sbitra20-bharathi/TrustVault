import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Download, Eye, Share2, Trash2, Upload, UserX } from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { EmptyState } from '../components/EmptyState.tsx';
import {
  api,
  getApiErrorMessage,
  type DocumentItem,
  type PermissionEntry,
} from '../services/api.ts';
import { formatDateTime } from '../utils/formatters.ts';

export function ShareDocumentPage() {
  const { id: routeDocId } = useParams();
  const [myDocs, setMyDocs] = useState<DocumentItem[]>([]);
  const [selectedDocId, setSelectedDocId] = useState<string>(routeDocId || '');
  const [permissions, setPermissions] = useState<PermissionEntry[]>([]);
  const [email, setEmail] = useState('');
  const [permission, setPermission] = useState<'VIEW' | 'DOWNLOAD'>('VIEW');
  const [loadingDocs, setLoadingDocs] = useState(true);
  const [loadingPerms, setLoadingPerms] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [busyUserId, setBusyUserId] = useState<string | null>(null);
  const [confirmDeleteDoc, setConfirmDeleteDoc] = useState(false);
  const [deletingDoc, setDeletingDoc] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await api.get<{ documents: DocumentItem[] }>('/documents/mine');
        if (!active) return;
        setMyDocs(res.data.documents);
        if (routeDocId) {
          setSelectedDocId(routeDocId);
        } else if (res.data.documents.length > 0) {
          setSelectedDocId(res.data.documents[0].id);
        }
      } catch (err) {
        if (active) setError(getApiErrorMessage(err, 'Failed to load documents.'));
      } finally {
        if (active) setLoadingDocs(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [routeDocId]);

  const loadPermissions = async (docId: string) => {
    if (!docId) {
      setPermissions([]);
      return;
    }
    setLoadingPerms(true);
    try {
      const res = await api.get<{ permissions: PermissionEntry[] }>(
        `/documents/${docId}`
      );
      setPermissions(res.data.permissions || []);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to load sharing permissions.'));
      setPermissions([]);
    } finally {
      setLoadingPerms(false);
    }
  };

  useEffect(() => {
    if (selectedDocId) {
      loadPermissions(selectedDocId);
    }
  }, [selectedDocId]);

  const handleShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedDocId) return;
    setError(null);
    setSuccess(null);
    setSubmitting(true);
    try {
      await api.post(`/documents/${selectedDocId}/share`, {
        email: email.trim(),
        permission,
      });
      setSuccess(
        `Granted ${permission} access to ${email.trim().toLowerCase()}.`
      );
      setEmail('');
      await loadPermissions(selectedDocId);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to share document.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleChangePermission = async (
    entry: PermissionEntry,
    nextPermission: 'VIEW' | 'DOWNLOAD'
  ) => {
    if (!selectedDocId) return;
    setError(null);
    setSuccess(null);
    setBusyUserId(entry.userId);
    try {
      await api.patch(
        `/documents/${selectedDocId}/permissions/${entry.userId}`,
        { permission: nextPermission }
      );
      setSuccess(
        `Updated ${entry.userEmail} to ${nextPermission} permission.`
      );
      await loadPermissions(selectedDocId);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to update permission.'));
    } finally {
      setBusyUserId(null);
    }
  };

  const handleRevoke = async (entry: PermissionEntry) => {
    if (!selectedDocId) return;
    setError(null);
    setSuccess(null);
    setBusyUserId(entry.userId);
    try {
      await api.post(`/documents/${selectedDocId}/revoke`, {
        targetUserId: entry.userId,
      });
      setSuccess(
        `Immediately revoked access for ${entry.userEmail}. All future requests will be denied.`
      );
      await loadPermissions(selectedDocId);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to revoke access.'));
    } finally {
      setBusyUserId(null);
    }
  };

  const selectedDoc = myDocs.find((d) => d.id === selectedDocId) || null;
  const activePermissions = permissions.filter((p) => !p.revokedAt);
  const revokedPermissions = permissions.filter((p) => Boolean(p.revokedAt));

  const handleDeleteDocument = async () => {
    if (!selectedDoc) return;
    setError(null);
    setSuccess(null);
    setDeletingDoc(true);
    try {
      await api.delete(`/documents/${selectedDoc.id}`);
      const remaining = myDocs.filter((d) => d.id !== selectedDoc.id);
      setMyDocs(remaining);
      const nextId = remaining.length > 0 ? remaining[0].id : '';
      setSelectedDocId(nextId);
      if (!nextId) {
        setPermissions([]);
      }
      setConfirmDeleteDoc(false);
      setSuccess(
        `Deleted "${selectedDoc.title}" and revoked access for all recipients immediately.`
      );
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to delete document.'));
    } finally {
      setDeletingDoc(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
          Share Document
        </h2>
        <p className="mt-1 text-[13.5px] text-slate-500">
          Grant explicit VIEW or DOWNLOAD access to registered users, or revoke
          access immediately.
        </p>
      </div>

      {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}
      {success && (
        <Alert variant="success" message={success} onDismiss={() => setSuccess(null)} />
      )}

      {loadingDocs ? (
        <div className="h-44 animate-pulse rounded-lg border border-slate-200/90 bg-white" />
      ) : myDocs.length === 0 ? (
        <div className="rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
          <EmptyState
            icon={Share2}
            title="Upload a document before sharing"
            description="Only document owners can configure sharing permissions."
            action={
              <Link
                to="/upload"
                className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-3.5 py-2 text-[13px] font-medium text-white transition-colors hover:bg-[#1E40AF]"
              >
                <Upload className="h-3.5 w-3.5" />
                Upload Document
              </Link>
            }
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Grant Access Form */}
          <form
            onSubmit={handleShare}
            className="h-fit space-y-5 rounded-lg border border-slate-200/90 bg-white p-5 shadow-[0_1px_2px_rgba(11,18,32,0.03)] sm:p-6 lg:col-span-5"
          >
            <div className="border-b border-slate-200/80 pb-3.5">
              <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
                Grant Access
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                Assign explicit recipient permissions enforced server-side.
              </p>
            </div>

            <div>
              <label
                htmlFor="share-doc-select"
                className="mb-1.5 block text-[13px] font-medium text-slate-700"
              >
                Document
              </label>
              <select
                id="share-doc-select"
                value={selectedDocId}
                onChange={(e) => setSelectedDocId(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-[13.5px] text-[#0B1220] transition-colors duration-150 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
              >
                {myDocs.map((doc) => (
                  <option key={doc.id} value={doc.id}>
                    {doc.title} ({doc.originalFilename})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="share-recipient-email"
                className="mb-1.5 block text-[13px] font-medium text-slate-700"
              >
                Registered user email
              </label>
              <input
                id="share-recipient-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="colleague@company.com"
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-[13.5px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
              />
            </div>

            <div>
              <span className="mb-1.5 block text-[13px] font-medium text-slate-700">
                Permission level
              </span>
              <div className="grid grid-cols-2 gap-1 rounded-md border border-slate-200 bg-slate-50 p-1">
                <button
                  type="button"
                  onClick={() => setPermission('VIEW')}
                  className={`flex items-center justify-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors duration-150 whitespace-nowrap ${
                    permission === 'VIEW'
                      ? 'bg-white text-[#0B1220] shadow-[0_1px_2px_rgba(11,18,32,0.06)] ring-1 ring-slate-200/80'
                      : 'text-slate-600 hover:text-[#0B1220]'
                  }`}
                >
                  <Eye className="h-3.5 w-3.5" />
                  VIEW only
                </button>
                <button
                  type="button"
                  onClick={() => setPermission('DOWNLOAD')}
                  className={`flex items-center justify-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors duration-150 whitespace-nowrap ${
                    permission === 'DOWNLOAD'
                      ? 'bg-white text-[#1D4ED8] shadow-[0_1px_2px_rgba(11,18,32,0.06)] ring-1 ring-slate-200/80'
                      : 'text-slate-600 hover:text-[#0B1220]'
                  }`}
                >
                  <Download className="h-3.5 w-3.5" />
                  DOWNLOAD
                </button>
              </div>
              <p className="mt-2 text-xs text-slate-500">
                {permission === 'VIEW'
                  ? 'Recipient can view inline only. Download API requests return HTTP 403.'
                  : 'Recipient can view inline and download the original file.'}
              </p>
            </div>

            <button
              type="submit"
              disabled={submitting || !selectedDocId}
              className="flex w-full items-center justify-center gap-1.5 rounded-md bg-[#1D4ED8] px-4 py-2 text-[13.5px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Share2 className="h-3.5 w-3.5" />
              {submitting ? 'Applying permission…' : 'Grant Access'}
            </button>
          </form>

          {/* Active & Revoked Permissions */}
          <div className="space-y-6 lg:col-span-7">
            <div className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 px-5 py-3.5">
                <div>
                  <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
                    Active Recipients
                  </h3>
                  <span className="font-mono text-xs text-slate-500 tabular-nums">
                    {activePermissions.length} active
                  </span>
                </div>
                {selectedDoc && (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteDoc(true)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-red-200 bg-white px-3 py-1.5 text-xs font-medium text-red-700 transition-colors duration-150 hover:bg-red-50 whitespace-nowrap"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete Document
                  </button>
                )}
              </div>

              {loadingPerms ? (
                <div className="space-y-3 p-5">
                  <div className="h-4 w-2/3 animate-pulse rounded bg-slate-100" />
                  <div className="h-4 w-1/2 animate-pulse rounded bg-slate-100" />
                </div>
              ) : activePermissions.length === 0 ? (
                <div className="px-5 py-12 text-center text-[13px] text-slate-500">
                  This document is currently private (owner only).
                </div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {activePermissions.map((entry) => (
                    <div
                      key={entry.id}
                      className="flex flex-col justify-between gap-3 px-5 py-3.5 transition-colors duration-100 hover:bg-slate-50/70 sm:flex-row sm:items-center"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-[13.5px] font-medium text-[#0B1220]">
                          {entry.userName}
                        </p>
                        <p className="truncate text-xs text-slate-500">
                          {entry.userEmail} · Updated {formatDateTime(entry.updatedAt)}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        <select
                          aria-label={`Permission for ${entry.userEmail}`}
                          value={entry.permission}
                          disabled={busyUserId === entry.userId}
                          onChange={(e) =>
                            handleChangePermission(
                              entry,
                              e.target.value as 'VIEW' | 'DOWNLOAD'
                            )
                          }
                          className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-[#0B1220] transition-colors hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
                        >
                          <option value="VIEW">VIEW</option>
                          <option value="DOWNLOAD">DOWNLOAD</option>
                        </select>

                        <button
                          type="button"
                          disabled={busyUserId === entry.userId}
                          onClick={() => handleRevoke(entry)}
                          className="inline-flex items-center gap-1.5 rounded-md border border-red-200 bg-white px-2.5 py-1.5 text-xs font-medium text-red-700 transition-colors duration-150 hover:bg-red-50 disabled:opacity-50 whitespace-nowrap"
                        >
                          <UserX className="h-3.5 w-3.5" />
                          Revoke
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {revokedPermissions.length > 0 && (
              <div className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
                <div className="border-b border-slate-200/80 px-5 py-3">
                  <h4 className="font-display text-[13.5px] font-semibold text-slate-700">
                    Revoked History
                  </h4>
                </div>
                <div className="divide-y divide-slate-100">
                  {revokedPermissions.map((entry) => (
                    <div
                      key={entry.id}
                      className="flex flex-wrap items-center justify-between gap-2 px-5 py-2.5 text-xs text-slate-500"
                    >
                      <span>
                        {entry.userName} ({entry.userEmail})
                      </span>
                      <span className="font-mono tabular-nums">
                        Revoked{' '}
                        {entry.revokedAt ? formatDateTime(entry.revokedAt) : ''}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmDeleteDoc && Boolean(selectedDoc)}
        title="Delete Shared Document?"
        description={
          selectedDoc
            ? `Permanently delete "${selectedDoc.title}"? This action cannot be undone.`
            : ''
        }
        details={
          activePermissions.length > 0
            ? `Access will be immediately revoked for all ${activePermissions.length} active ${activePermissions.length === 1 ? 'recipient' : 'recipients'}, and old links or API requests will be rejected. Audit history remains preserved.`
            : 'The document file will be permanently removed and old links or API requests will be rejected. Audit history remains preserved.'
        }
        confirmLabel="Delete Document"
        loading={deletingDoc}
        onConfirm={handleDeleteDocument}
        onCancel={() => setConfirmDeleteDoc(false)}
      />
    </div>
  );
}
