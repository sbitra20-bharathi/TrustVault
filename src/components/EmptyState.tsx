import React from 'react';

interface EmptyStateProps {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
  action?: React.ReactNode;
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
}: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
      <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-slate-200/90 bg-slate-50 text-slate-500">
        <Icon className="h-[18px] w-[18px]" aria-hidden="true" />
      </div>
      <h4 className="mt-4 font-display text-sm font-semibold text-[#0B1220]">
        {title}
      </h4>
      <p className="mt-1.5 max-w-sm text-[13px] leading-relaxed text-slate-500">
        {description}
      </p>
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}
