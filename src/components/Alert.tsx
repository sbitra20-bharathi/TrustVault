import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

interface AlertProps {
  variant: 'error' | 'success' | 'info';
  message: string;
  onDismiss?: () => void;
}

export function Alert({ variant, message, onDismiss }: AlertProps) {
  const styles = {
    error: 'bg-red-50/70 border-red-200 text-red-900',
    success: 'bg-emerald-50/70 border-emerald-200 text-emerald-950',
    info: 'bg-blue-50/70 border-blue-200 text-slate-900',
  }[variant];

  const Icon =
    variant === 'error'
      ? AlertCircle
      : variant === 'success'
        ? CheckCircle2
        : Info;

  const iconColor = {
    error: 'text-red-600',
    success: 'text-emerald-700',
    info: 'text-[#1D4ED8]',
  }[variant];

  return (
    <div
      role="alert"
      className={`flex items-start justify-between gap-3 rounded-lg border px-4 py-3 text-[13px] ${styles}`}
    >
      <div className="flex items-start gap-2.5">
        <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} aria-hidden="true" />
        <span className="leading-relaxed">{message}</span>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss message"
          className="rounded-md p-1 opacity-60 transition-opacity duration-150 hover:opacity-100"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );
}
