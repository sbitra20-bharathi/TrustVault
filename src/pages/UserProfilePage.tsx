import React, { useEffect, useState } from 'react';
import { KeyRound, LogOut } from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { PasswordInput } from '../components/PasswordInput.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { api, getApiErrorMessage } from '../services/api.ts';
import { formatDateTime } from '../utils/formatters.ts';

interface SessionRow {
  id: string;
  ipAddress: string | null;
  userAgent: string | null;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
  isCurrent: boolean;
  isActive: boolean;
}

export function UserProfilePage() {
  const { user, refreshUser } = useAuth();
  const [sessions, setSessions] = useState<SessionRow[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(true);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [savingPassword, setSavingPassword] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const loadSessions = async () => {
    try {
      const res = await api.get<{ sessions: SessionRow[] }>('/auth/sessions');
      setSessions(res.data.sessions);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to load sessions.'));
    } finally {
      setLoadingSessions(false);
    }
  };

  useEffect(() => {
    loadSessions();
  }, []);

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (newPassword !== confirmPassword) {
      setError('New passwords do not match.');
      return;
    }

    setSavingPassword(true);
    try {
      await api.post('/auth/change-password', {
        currentPassword: user?.hasPassword ? currentPassword : undefined,
        newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setSuccess('Password updated and other active sessions revoked.');
      await Promise.all([refreshUser(), loadSessions()]);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to update password.'));
    } finally {
      setSavingPassword(false);
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setError(null);
    try {
      await api.delete(`/auth/sessions/${sessionId}`);
      await loadSessions();
      await refreshUser();
      setSuccess('Session revoked.');
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to revoke session.'));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
          User Profile
        </h2>
        <p className="mt-1 text-[13.5px] text-slate-500">
          Manage your account credentials and inspect active server-side sessions.
        </p>
      </div>

      {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}
      {success && (
        <Alert variant="success" message={success} onDismiss={() => setSuccess(null)} />
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Account Identity */}
        <section className="h-fit rounded-lg border border-slate-200/90 bg-white p-5 shadow-[0_1px_2px_rgba(11,18,32,0.03)] sm:p-6 lg:col-span-5">
          <div className="border-b border-slate-200/80 pb-3">
            <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
              Account Information
            </h3>
          </div>
          <dl className="divide-y divide-slate-100 text-[13.5px]">
            <div className="py-3">
              <dt className="text-xs font-medium text-slate-500">Full name</dt>
              <dd className="mt-0.5 font-medium text-[#0B1220]">{user?.name}</dd>
            </div>
            <div className="py-3">
              <dt className="text-xs font-medium text-slate-500">Email address</dt>
              <dd className="mt-0.5 text-[#0B1220]">{user?.email}</dd>
            </div>
            <div className="py-3">
              <dt className="text-xs font-medium text-slate-500">Role</dt>
              <dd className="mt-0.5 font-medium text-[#1D4ED8]">
                {user?.role === 'ADMIN' ? 'Administrator' : 'Standard User'}
              </dd>
            </div>
            <div className="py-3">
              <dt className="text-xs font-medium text-slate-500">User UUID</dt>
              <dd className="mt-0.5 break-all font-mono text-xs text-slate-600">
                {user?.id}
              </dd>
            </div>
            <div className="pt-3">
              <dt className="text-xs font-medium text-slate-500">Member since</dt>
              <dd className="mt-0.5 font-mono text-xs text-slate-600 tabular-nums">
                {user?.createdAt ? formatDateTime(user.createdAt) : '—'}
              </dd>
            </div>
          </dl>
        </section>

        {/* Password Security */}
        <section className="rounded-lg border border-slate-200/90 bg-white p-5 shadow-[0_1px_2px_rgba(11,18,32,0.03)] sm:p-6 lg:col-span-7">
          <div className="border-b border-slate-200/80 pb-3">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-slate-400" />
              <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
                {user?.hasPassword ? 'Change Password' : 'Set Account Password'}
              </h3>
            </div>
            <p className="mt-1 text-xs text-slate-500">
              Passwords are hashed with bcrypt (12 salt rounds). Updating your password
              automatically revokes all other sessions.
            </p>
          </div>

          <form onSubmit={handlePasswordChange} className="mt-5 space-y-4">
            {user?.hasPassword && (
              <div>
                <label
                  htmlFor="current-password"
                  className="mb-1.5 block text-[13px] font-medium text-slate-700"
                >
                  Current password
                </label>
                <PasswordInput
                  id="current-password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                />
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="new-password"
                  className="mb-1.5 block text-[13px] font-medium text-slate-700"
                >
                  New password
                </label>
                <PasswordInput
                  id="new-password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="8+ chars, letter & number"
                />
              </div>
              <div>
                <label
                  htmlFor="confirm-new-password"
                  className="mb-1.5 block text-[13px] font-medium text-slate-700"
                >
                  Confirm new password
                </label>
                <PasswordInput
                  id="confirm-new-password"
                  required
                  minLength={8}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                />
              </div>
            </div>

            <div className="pt-1">
              <button
                type="submit"
                disabled={savingPassword}
                className="rounded-md bg-[#1D4ED8] px-4 py-2 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:opacity-60"
              >
                {savingPassword ? 'Updating…' : 'Update Password'}
              </button>
            </div>
          </form>
        </section>
      </div>

      {/* Active Server-Side Sessions */}
      <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        <div className="border-b border-slate-200/80 px-5 py-3.5">
          <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
            Server-Side Sessions
          </h3>
          <p className="mt-0.5 text-xs text-slate-500">
            Sessions are stored as SHA-256 digests in PostgreSQL and transmitted via
            HttpOnly cookies.
          </p>
        </div>

        {loadingSessions ? (
          <div className="p-5">
            <div className="h-4 w-1/2 animate-pulse rounded bg-slate-100" />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-slate-200/80 bg-slate-50/70 text-[12px] font-medium text-slate-500">
                  <th className="px-5 py-2.5 font-medium">Status</th>
                  <th className="px-5 py-2.5 font-medium">Client / User Agent</th>
                  <th className="px-5 py-2.5 font-medium">Created</th>
                  <th className="px-5 py-2.5 font-medium">Expires</th>
                  <th className="px-5 py-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {sessions.map((s) => (
                  <tr
                    key={s.id}
                    className="transition-colors duration-100 hover:bg-slate-50/70"
                  >
                    <td className="px-5 py-3 text-xs font-medium whitespace-nowrap">
                      {s.isCurrent ? (
                        <span className="text-emerald-700">Current session</span>
                      ) : s.isActive ? (
                        <span className="text-[#1D4ED8]">Active</span>
                      ) : (
                        <span className="text-slate-400">Revoked / Expired</span>
                      )}
                    </td>
                    <td className="max-w-xs truncate px-5 py-3 text-xs text-slate-600">
                      {s.userAgent || 'Unknown client'}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {formatDateTime(s.createdAt)}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {formatDateTime(s.expiresAt)}
                    </td>
                    <td className="px-5 py-3 text-right">
                      {s.isActive && (
                        <button
                          type="button"
                          onClick={() => handleRevokeSession(s.id)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-red-700 transition-colors hover:underline whitespace-nowrap"
                        >
                          <LogOut className="h-3.5 w-3.5" />
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
