import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  FileText,
  History,
  Share2,
  Upload,
  Users,
} from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { EmptyState } from '../components/EmptyState.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import {
  api,
  getApiErrorMessage,
  type AuditEntry,
} from '../services/api.ts';
import {
  formatActionLabel,
  formatDateTime,
  formatShortHash,
  getActionTextColor,
} from '../utils/formatters.ts';

interface DashboardData {
  stats: {
    totalUploaded: number;
    totalSharedByMe: number;
    totalSharedWithMe: number;
  };
  storage: {
    provider: 's3' | 'postgres' | 'local';
    bucketConfigured: boolean;
  };
  recentActivity: AuditEntry[];
}

export function DashboardPage() {
  const { user } = useAuth();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await api.get<DashboardData>('/documents/dashboard');
        if (active) setData(res.data);
      } catch (err) {
        if (active) setError(getApiErrorMessage(err, 'Unable to load dashboard.'));
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const metrics = [
    {
      to: '/documents',
      label: 'Uploaded Documents',
      value: data?.stats.totalUploaded ?? 0,
      caption: 'Private by default · Owned by you',
      icon: FileText,
    },
    {
      to: '/share',
      label: 'Shared Documents',
      value: data?.stats.totalSharedByMe ?? 0,
      caption: 'Owned files with active recipients',
      icon: Share2,
    },
    {
      to: '/shared',
      label: 'Shared With Me',
      value: data?.stats.totalSharedWithMe ?? 0,
      caption: 'Documents granted to your account',
      icon: Users,
    },
  ];

  return (
    <div className="space-y-7">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <h2 className="font-display text-[22px] font-semibold tracking-[-0.022em] text-[#0B1220]">
            Welcome back, {user?.name}
          </h2>
          <p className="mt-1 text-[13.5px] text-slate-500">
            Overview of your private documents, active sharing grants, and
            verified security events.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/share"
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-[13px] font-medium text-slate-700 transition-colors duration-150 hover:border-slate-400 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Share2 className="h-3.5 w-3.5 text-slate-500" />
            Share Document
          </Link>
          <Link
            to="/upload"
            className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-3.5 py-2 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] whitespace-nowrap shrink-0"
          >
            <Upload className="h-3.5 w-3.5" />
            Upload New
          </Link>
        </div>
      </div>

      {error && <Alert variant="error" message={error} onDismiss={() => setError(null)} />}

      {/* Unified Architectural Metric Strip */}
      <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        <div className="grid grid-cols-1 divide-y divide-slate-200/80 sm:grid-cols-3 sm:divide-x sm:divide-y-0">
          {metrics.map((item) => {
            const Icon = item.icon;
            return (
              <Link
                key={item.to}
                to={item.to}
                className="group block px-6 py-5 transition-colors duration-150 hover:bg-slate-50/75"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2 text-[13px] font-medium text-slate-600">
                    <Icon className="h-3.5 w-3.5 text-slate-400 transition-colors group-hover:text-[#1D4ED8]" />
                    {item.label}
                  </span>
                  <ArrowUpRight className="h-3.5 w-3.5 text-slate-300 transition-colors group-hover:text-[#1D4ED8]" />
                </div>
                {loading ? (
                  <div className="mt-3 h-8 w-16 animate-pulse rounded bg-slate-100" />
                ) : (
                  <p className="mt-2.5 font-mono text-[28px] font-semibold leading-none text-[#0B1220] tabular-nums">
                    {item.value}
                  </p>
                )}
                <p className="mt-2 text-xs text-slate-500">{item.caption}</p>
              </Link>
            );
          })}
        </div>
      </section>

      {/* Recent Activity Table */}
      <section className="overflow-hidden rounded-lg border border-slate-200/90 bg-white shadow-[0_1px_2px_rgba(11,18,32,0.03)]">
        <div className="flex items-center justify-between border-b border-slate-200/80 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-slate-400" />
            <h3 className="font-display text-[14.5px] font-semibold text-[#0B1220]">
              Recent Activity
            </h3>
          </div>
          <Link
            to="/audit"
            className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] transition-colors hover:text-[#1E40AF] whitespace-nowrap"
          >
            View full audit log
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        {loading ? (
          <div className="divide-y divide-slate-100 px-5 py-3">
            {[1, 2, 3, 4].map((n) => (
              <div key={n} className="flex items-center justify-between py-3">
                <div className="h-4 w-48 animate-pulse rounded bg-slate-100" />
                <div className="h-4 w-32 animate-pulse rounded bg-slate-100" />
              </div>
            ))}
          </div>
        ) : !data || data.recentActivity.length === 0 ? (
          <EmptyState
            icon={History}
            title="No recorded activity yet"
            description="Upload your first private document to see hash-chained audit events here."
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
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-slate-200/80 bg-slate-50/70 text-[12px] font-medium text-slate-500">
                  <th className="px-5 py-2.5 font-medium">Seq</th>
                  <th className="px-5 py-2.5 font-medium">Action</th>
                  <th className="px-5 py-2.5 font-medium">Document / Details</th>
                  <th className="px-5 py-2.5 font-medium">Actor</th>
                  <th className="px-5 py-2.5 font-medium">Timestamp</th>
                  <th className="px-5 py-2.5 text-right font-medium">Entry Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.recentActivity.map((entry) => (
                  <tr
                    key={entry.id}
                    className="transition-colors duration-100 hover:bg-slate-50/70"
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
                    <td className="px-5 py-3 text-slate-700">
                      {entry.documentId ? (
                        <Link
                          to={`/documents/${entry.documentId}`}
                          className="font-medium text-[#0B1220] transition-colors hover:text-[#1D4ED8] hover:underline"
                        >
                          {entry.documentTitle ||
                            (entry.metadata?.title as string) ||
                            'Document'}
                        </Link>
                      ) : (
                        <span className="text-slate-500">Session authentication</span>
                      )}
                    </td>
                    <td className="px-5 py-3 text-slate-600">
                      {entry.actorName}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {formatDateTime(entry.timestampIso)}
                    </td>
                    <td className="px-5 py-3 text-right font-mono text-xs text-slate-500">
                      {formatShortHash(entry.currentHash)}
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
