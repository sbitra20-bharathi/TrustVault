import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Shield, ShieldCheck, Users } from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import {
  api,
  getApiErrorMessage,
  type ChainVerification,
} from '../services/api.ts';
import { formatBytes, formatDateTime } from '../utils/formatters.ts';

interface AdminOverview {
  stats: {
    totalUsers: number;
    activeDocuments: number;
    activeShares: number;
    totalAuditEntries: number;
  };
  storage: {
    provider: 's3' | 'postgres' | 'local';
    bucketConfigured: boolean;
  };
  chainVerification: ChainVerification;
}

interface AdminUserRow {
  id: string;
  name: string;
  email: string;
  role: 'USER' | 'ADMIN';
  createdAt: string;
  documentCount: number;
}

interface AdminDocumentRow {
  id: string;
  title: string;
  originalFilename: string;
  extension: string;
  sizeBytes: number;
  storageProvider: string;
  createdAt: string;
  deletedAt: string | null;
  ownerName: string;
  ownerEmail: string;
}

export function AdminDashboardPage() {
  const { user, refreshUser } = useAuth();
  const [bootstrapStatus, setBootstrapStatus] = useState<{
    hasAdmin: boolean;
    secretConfigured: boolean;
    canClaimFirstAdmin: boolean;
    requiresSecret: boolean;
  } | null>(null);
  const [setupSecret, setSetupSecret] = useState('');
  const [claiming, setClaiming] = useState(false);

  const [overview, setOverview] = useState<AdminOverview | null>(null);
  const [users, setUsers] = useState<AdminUserRow[]>([]);
  const [documents, setDocuments] = useState<AdminDocumentRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyUserId, setBusyUserId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const loadAdminData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      if (user?.role !== 'ADMIN') {
        const statusRes = await api.get('/admin/bootstrap-status');
        setBootstrapStatus(statusRes.data);
        setLoading(false);
        return;
      }

      const [overviewRes, usersRes, docsRes] = await Promise.all([
        api.get<AdminOverview>('/admin/overview'),
        api.get<{ users: AdminUserRow[] }>('/admin/users'),
        api.get<{ documents: AdminDocumentRow[] }>('/admin/documents'),
      ]);

      setOverview(overviewRes.data);
      setUsers(usersRes.data.users);
      setDocuments(docsRes.data.documents);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load admin console.'));
    } finally {
      setLoading(false);
    }
  }, [user?.role]);

  useEffect(() => {
    loadAdminData();
  }, [loadAdminData]);

  const handleClaimAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setClaiming(true);
    try {
      await api.post('/admin/bootstrap', {
        secret: setupSecret || undefined,
      });
      await refreshUser();
      setSuccess('Administrator role enabled for your account.');
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to claim administrator role.'));
    } finally {
      setClaiming(false);
    }
  };

  const handleRoleToggle = async (target: AdminUserRow) => {
    const nextRole = target.role === 'ADMIN' ? 'USER' : 'ADMIN';
    setError(null);
    setSuccess(null);
    setBusyUserId(target.id);
    try {
      await api.patch(`/admin/users/${target.id}/role`, { role: nextRole });
      setSuccess(`Updated ${target.email} role to ${nextRole}.`);
      await loadAdminData();
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to update user role.'));
    } finally {
      setBusyUserId(null);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <div className="h-7 w-56 animate-pulse rounded bg-slate-200/80" />
        <div className="h-44 animate-pulse rounded-lg border border-slate-200/90 bg-white" />
      </div>
    );
  }

  if (user?.role !== 'ADMIN') {
    return (
      <div className="mx-auto max-w-xl space-y-6">
        <div>
          <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
            Admin Dashboard
          </h2>
          <p className="mt-1 text-[13.5px] text-slate-500">
            Explicit administrator authorization is required to view system-wide
            accounts, documents, and governance controls.
          </p>
        </div>

        {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}
        {success && (
          <Alert variant="success" message={success} onDismiss={() => setSuccess(null)} />
        )}

        <div className="space-y-4 rounded-lg border border-slate-200/90 bg-white p-6 shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-md border border-slate-200 bg-slate-50 text-[#1D4ED8]">
              <Shield className="h-4 w-4" />
            </span>
            <h3 className="font-display text-[15px] font-semibold text-[#0B1220]">
              {bootstrapStatus?.canClaimFirstAdmin
                ? 'Initial Administrator Setup'
                : 'Administrator Access Required'}
            </h3>
          </div>

          {bootstrapStatus?.canClaimFirstAdmin ? (
            <form onSubmit={handleClaimAdmin} className="space-y-4">
              <p className="text-[13.5px] leading-relaxed text-slate-600">
                No administrator has been initialized yet. Enter the server-configured
                one-time administrator setup secret to promote your signed-in account.
                Once completed, this setup locks permanently.
              </p>

              <div>
                <label
                  htmlFor="admin-secret"
                  className="mb-1.5 block text-[13px] font-medium text-slate-700"
                >
                  Administrator Setup Secret
                </label>
                <input
                  id="admin-secret"
                  type="password"
                  required
                  minLength={16}
                  autoComplete="off"
                  value={setupSecret}
                  onChange={(e) => setSetupSecret(e.target.value)}
                  placeholder="Enter configured ADMIN_SETUP_SECRET"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-[13.5px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
                />
              </div>

              <button
                type="submit"
                disabled={claiming}
                className="rounded-md bg-[#1D4ED8] px-4 py-2 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:opacity-60"
              >
                {claiming ? 'Verifying…' : 'Complete One-Time Admin Setup'}
              </button>
            </form>
          ) : bootstrapStatus && !bootstrapStatus.hasAdmin ? (
            <p className="text-[13.5px] leading-relaxed text-slate-600">
              Initial administrator setup is disabled because a strong{' '}
              <span className="font-mono text-xs text-[#0B1220]">
                ADMIN_SETUP_SECRET
              </span>{' '}
              (16+ characters) has not been configured in server environment secrets.
              Arbitrary users cannot claim administrator access without this secret.
            </p>
          ) : (
            <p className="text-[13.5px] leading-relaxed text-slate-600">
              Your account ({user?.email}) has standard member permissions. Initial
              administrator setup is permanently locked; an existing administrator
              must promote your account to access this console.
            </p>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-7">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
            Admin Dashboard
          </h2>
          <p className="mt-1 text-[13.5px] text-slate-500">
            System-wide governance, role management, document oversight, and
            audit chain integrity.
          </p>
        </div>
        <Link
          to="/audit"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-[13px] font-medium text-slate-700 transition-colors duration-150 hover:border-slate-400 hover:bg-slate-50 whitespace-nowrap"
        >
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
          Open Full Audit Ledger
        </Link>
      </div>

      {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}
      {success && (
        <Alert variant="success" message={success} onDismiss={() => setSuccess(null)} />
      )}

      {/* Unified Architectural Telemetry Strip */}
      {overview && (
        <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
          <div className="grid grid-cols-1 divide-y divide-slate-200/80 sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
            <div className="px-5 py-4.5">
              <p className="text-xs font-medium text-slate-500">Registered Users</p>
              <p className="mt-2 font-mono text-2xl font-semibold leading-none text-[#0B1220] tabular-nums">
                {overview.stats.totalUsers}
              </p>
            </div>
            <div className="px-5 py-4.5">
              <p className="text-xs font-medium text-slate-500">Active Documents</p>
              <p className="mt-2 font-mono text-2xl font-semibold leading-none text-[#0B1220] tabular-nums">
                {overview.stats.activeDocuments}
              </p>
            </div>
            <div className="px-5 py-4.5">
              <p className="text-xs font-medium text-slate-500">Active Share Grants</p>
              <p className="mt-2 font-mono text-2xl font-semibold leading-none text-[#0B1220] tabular-nums">
                {overview.stats.activeShares}
              </p>
            </div>
            <div className="px-5 py-4.5">
              <p className="text-xs font-medium text-slate-500">Audit Chain Status</p>
              <p
                className={`mt-2 text-[13.5px] font-semibold ${
                  overview.chainVerification.valid
                    ? 'text-emerald-700'
                    : 'text-red-700'
                }`}
              >
                {overview.chainVerification.valid
                  ? `Verified (${overview.stats.totalAuditEntries} entries)`
                  : 'Integrity mismatch detected'}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Storage:{' '}
                {overview.storage.provider === 's3'
                  ? 'Private S3 bucket'
                  : 'Private encrypted vault'}
              </p>
            </div>
          </div>
        </section>
      )}

      {/* User Directory */}
      <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        <div className="flex items-center justify-between border-b border-slate-200/80 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Users className="h-4 w-4 text-slate-400" />
            <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
              User Accounts
            </h3>
          </div>
          <span className="font-mono text-xs text-slate-500 tabular-nums">
            {users.length} accounts
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-slate-200/80 bg-slate-50/70 text-[12px] font-medium text-slate-500">
                <th className="px-5 py-2.5 font-medium">User</th>
                <th className="px-5 py-2.5 font-medium">Role</th>
                <th className="px-5 py-2.5 text-right font-medium">Documents</th>
                <th className="px-5 py-2.5 font-medium">Joined</th>
                <th className="px-5 py-2.5 text-right font-medium">Manage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.map((u) => (
                <tr
                  key={u.id}
                  className="transition-colors duration-100 hover:bg-slate-50/70"
                >
                  <td className="px-5 py-3">
                    <p className="font-medium text-[#0B1220]">{u.name}</p>
                    <p className="text-xs text-slate-500">{u.email}</p>
                  </td>
                  <td className="px-5 py-3 text-xs font-medium">
                    <span
                      className={
                        u.role === 'ADMIN' ? 'text-[#1D4ED8]' : 'text-slate-600'
                      }
                    >
                      {u.role}
                    </span>
                  </td>
                  <td className="px-5 py-3 text-right font-mono text-xs text-slate-600 tabular-nums">
                    {u.documentCount}
                  </td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                    {formatDateTime(u.createdAt)}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <button
                      type="button"
                      disabled={busyUserId === u.id}
                      onClick={() => handleRoleToggle(u)}
                      className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors duration-150 hover:border-slate-400 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
                    >
                      {u.role === 'ADMIN' ? 'Demote to User' : 'Promote to Admin'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* System Documents */}
      <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        <div className="flex items-center justify-between border-b border-slate-200/80 px-5 py-3.5">
          <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
            All Documents Registry
          </h3>
          <span className="font-mono text-xs text-slate-500 tabular-nums">
            {documents.length} records
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-slate-200/80 bg-slate-50/70 text-[12px] font-medium text-slate-500">
                <th className="px-5 py-2.5 font-medium">Document</th>
                <th className="px-5 py-2.5 font-medium">Owner</th>
                <th className="px-5 py-2.5 text-right font-medium">Size</th>
                <th className="px-5 py-2.5 font-medium">State</th>
                <th className="px-5 py-2.5 font-medium">Uploaded</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {documents.map((doc) => (
                <tr
                  key={doc.id}
                  className="transition-colors duration-100 hover:bg-slate-50/70"
                >
                  <td className="px-5 py-3">
                    {doc.deletedAt ? (
                      <span className="text-slate-500 line-through">
                        {doc.title}
                      </span>
                    ) : (
                      <Link
                        to={`/documents/${doc.id}`}
                        className="font-medium text-[#0B1220] transition-colors hover:text-[#1D4ED8] hover:underline"
                      >
                        {doc.title}
                      </Link>
                    )}
                    <p className="text-xs text-slate-500">
                      {doc.originalFilename}
                    </p>
                  </td>
                  <td className="px-5 py-3 text-xs text-slate-600">
                    {doc.ownerName} · {doc.ownerEmail}
                  </td>
                  <td className="px-5 py-3 text-right font-mono text-xs text-slate-600 tabular-nums">
                    {formatBytes(doc.sizeBytes)}
                  </td>
                  <td className="px-5 py-3 text-xs font-medium">
                    {doc.deletedAt ? (
                      <span className="text-red-700">Deleted (Audit kept)</span>
                    ) : (
                      <span className="text-emerald-700">Active</span>
                    )}
                  </td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                    {formatDateTime(doc.createdAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
