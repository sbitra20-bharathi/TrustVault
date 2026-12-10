import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ChevronDown,
  ChevronUp,
  History,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { EmptyState } from '../components/EmptyState.tsx';
import {
  api,
  getApiErrorMessage,
  type AuditEntry,
  type ChainVerification,
} from '../services/api.ts';
import {
  formatActionLabel,
  formatDateTime,
  formatShortHash,
  getActionTextColor,
} from '../utils/formatters.ts';

const ACTION_FILTERS = [
  'ALL',
  'LOGIN',
  'UPLOAD',
  'SHARE',
  'REVOKE',
  'VIEW',
  'DOWNLOAD',
  'DELETE',
] as const;

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditEntry[]>([]);
  const [scope, setScope] = useState<string>('');
  const [actionFilter, setActionFilter] = useState<string>('ALL');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<ChainVerification | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(async (selectedAction: string) => {
    setLoading(true);
    setError(null);
    try {
      const params =
        selectedAction !== 'ALL' ? { action: selectedAction } : undefined;
      const res = await api.get<{ scope: string; logs: AuditEntry[] }>('/audit', {
        params,
      });
      setLogs(res.data.logs);
      setScope(res.data.scope);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to retrieve audit logs.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadLogs(actionFilter);
  }, [actionFilter, loadLogs]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    setError(null);
    try {
      const res = await api.get<{ verification: ChainVerification }>(
        '/audit/verify'
      );
      setVerification(res.data.verification);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to verify hash chain.'));
    } finally {
      setVerifying(false);
    }
  };


  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
            Audit Logs
          </h2>
          <p className="mt-1 text-[13.5px] text-slate-500">
            Append-only SHA-256 hash-chained security ledger protected by
            PostgreSQL immutability triggers.
            {scope === 'SYSTEM'
              ? ' Viewing full system ledger (Administrator).'
              : ' Showing events for your account and owned documents.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleVerifyChain}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-3.5 py-2 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:opacity-60 whitespace-nowrap"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {verifying ? 'Verifying SHA-256 Chain…' : 'Verify Hash Chain'}
          </button>
        </div>
      </div>

      {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}

      {verification && (
        <div
          className={`flex flex-col justify-between gap-3 rounded-lg border px-4 py-3.5 sm:flex-row sm:items-center ${
            verification.valid
              ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950'
              : 'border-red-200 bg-red-50/70 text-red-950'
          }`}
        >
          <div className="flex items-start gap-2.5">
            {verification.valid ? (
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
            ) : (
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-red-600" />
            )}
            <div className="text-[13px]">
              <p className="font-semibold">
                {verification.valid
                  ? `Hash chain integrity verified across ${verification.totalChecked} entries`
                  : 'Tampering detected in audit log chain'}
              </p>
              <p className="mt-0.5 break-all font-mono text-xs opacity-80">
                {verification.valid
                  ? `Latest digest: ${verification.latestHash || 'Genesis'} · Checked ${formatDateTime(verification.verifiedAt)}`
                  : verification.reason}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Action Filter Segmented Bar */}
      <div className="inline-flex max-w-full flex-wrap items-center gap-1 rounded-md border border-slate-200/90 bg-slate-100/80 p-1">
        {ACTION_FILTERS.map((action) => (
          <button
            key={action}
            type="button"
            onClick={() => setActionFilter(action)}
            className={`rounded px-2.5 py-1 text-xs font-medium transition-colors duration-150 whitespace-nowrap ${
              actionFilter === action
                ? 'bg-white text-[#0B1220] shadow-[0_1px_2px_rgba(11,18,32,0.06)] ring-1 ring-slate-200/80'
                : 'text-slate-600 hover:text-[#0B1220]'
            }`}
          >
            {action === 'ALL' ? 'All Events' : formatActionLabel(action)}
          </button>
        ))}
      </div>

      <div className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        {loading ? (
          <div className="divide-y divide-slate-100 px-5 py-3">
            {[1, 2, 3, 4, 5].map((n) => (
              <div key={n} className="flex items-center justify-between py-3">
                <div className="h-4 w-56 animate-pulse rounded bg-slate-100" />
                <div className="h-4 w-36 animate-pulse rounded bg-slate-100" />
              </div>
            ))}
          </div>
        ) : logs.length === 0 ? (
          <EmptyState
            icon={History}
            title="No audit entries match the selected filter"
            description="Security actions such as uploads, views, downloads, shares, and revocations are recorded here automatically."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-slate-200/80 bg-slate-50/70 text-[12px] font-medium text-slate-500">
                  <th className="px-5 py-2.5 font-medium">Seq</th>
                  <th className="px-5 py-2.5 font-medium">Action</th>
                  <th className="px-5 py-2.5 font-medium">Actor</th>
                  <th className="px-5 py-2.5 font-medium">Document / Target</th>
                  <th className="px-5 py-2.5 font-medium">Timestamp</th>
                  <th className="px-5 py-2.5 text-right font-medium">Current SHA-256</th>
                  <th className="px-4 py-2.5 text-right font-medium">Chain</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {logs.map((entry) => {
                  const expanded = expandedId === entry.id;
                  return (
                    <tr
                      key={entry.id}
                      className="align-top transition-colors duration-100 hover:bg-slate-50/70"
                    >
                      <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums">
                        #{entry.sequenceNumber}
                      </td>
                      <td
                        className={`px-5 py-3 font-medium whitespace-nowrap ${getActionTextColor(
                          entry.action
                        )}`}
                      >
                        {formatActionLabel(entry.action)}
                      </td>
                      <td className="px-5 py-3">
                        <p className="font-medium text-[#0B1220]">{entry.actorName}</p>
                        <p className="text-xs text-slate-500">{entry.actorEmail}</p>
                      </td>
                      <td className="px-5 py-3 text-slate-700">
                        {entry.documentId ? (
                          <Link
                            to={`/documents/${entry.documentId}`}
                            className="font-medium text-[#0B1220] transition-colors hover:text-[#1D4ED8] hover:underline"
                          >
                            {entry.documentTitle ||
                              (entry.metadata?.title as string) ||
                              entry.documentId.slice(0, 8)}
                          </Link>
                        ) : (
                          <span className="text-slate-500">Account session</span>
                        )}
                        {entry.targetUserEmail && (
                          <p className="text-xs text-slate-500">
                            Target: {entry.targetUserEmail}
                            {entry.metadata?.permission
                              ? ` · ${String(entry.metadata.permission)}`
                              : ''}
                          </p>
                        )}
                        {expanded && (
                          <div className="mt-2.5 space-y-1 rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-600">
                            <p className="break-all">
                              <span className="font-semibold text-[#0B1220]">
                                Entry ID:{' '}
                              </span>
                              {entry.id}
                            </p>
                            <p className="break-all">
                              <span className="font-semibold text-[#0B1220]">
                                Previous Hash:{' '}
                              </span>
                              {entry.previousHash}
                            </p>
                            <p className="break-all">
                              <span className="font-semibold text-[#0B1220]">
                                Current Hash:{' '}
                              </span>
                              {entry.currentHash}
                            </p>
                          </div>
                        )}
                      </td>
                      <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                        {formatDateTime(entry.timestampIso)}
                      </td>
                      <td className="px-5 py-3 text-right font-mono text-xs text-slate-600">
                        {formatShortHash(entry.currentHash)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedId(expanded ? null : entry.id)
                          }
                          aria-label="Inspect full hash chain details"
                          className="rounded-md p-1 text-slate-500 transition-colors hover:bg-slate-200/70 hover:text-[#0B1220]"
                        >
                          {expanded ? (
                            <ChevronUp className="h-4 w-4" />
                          ) : (
                            <ChevronDown className="h-4 w-4" />
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
