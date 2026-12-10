import React, { useState } from 'react';
import { Eye, EyeOff, Shield } from 'lucide-react';

interface PasswordInputProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type'> {
  showProtectedLabel?: boolean;
  leadingIcon?: React.ReactNode;
}

export function PasswordInput({
  className = '',
  showProtectedLabel = true,
  leadingIcon,
  ...props
}: PasswordInputProps) {
  const [visible, setVisible] = useState(false);

  return (
    <div>
      <div className="relative">
        {leadingIcon && (
          <span
            aria-hidden="true"
            className="pointer-events-none absolute inset-y-0 left-0 flex w-10 items-center justify-center text-slate-400"
          >
            {leadingIcon}
          </span>
        )}
        <input
          {...props}
          type={visible ? 'text' : 'password'}
          className={`w-full rounded-md border border-slate-300 bg-white ${
            leadingIcon ? 'pl-10' : 'px-3'
          } py-2.5 pr-10 text-[13.5px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15 ${className}`}
        />
        <button
          type="button"
          onClick={() => setVisible((prev) => !prev)}
          aria-label={visible ? 'Hide password' : 'Show password'}
          aria-pressed={visible}
          className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-md text-slate-400 transition-colors duration-150 hover:text-slate-700 focus-visible:text-[#1D4ED8] focus-visible:outline-none"
        >
          {visible ? (
            <EyeOff className="h-4 w-4" aria-hidden="true" />
          ) : (
            <Eye className="h-4 w-4" aria-hidden="true" />
          )}
        </button>
      </div>
      {showProtectedLabel && (
        <div className="mt-1.5 flex items-center gap-1.5 text-[11.5px] text-slate-500">
          <Shield className="h-3 w-3 shrink-0 text-slate-400" aria-hidden="true" />
          <span>Protected Password</span>
        </div>
      )}
    </div>
  );
}
