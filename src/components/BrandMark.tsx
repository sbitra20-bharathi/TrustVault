import React from 'react';

interface BrandMarkProps {
  size?: 'sm' | 'md';
  tone?: 'dark' | 'light';
}

/**
 * Geometric TrustVault emblem — architectural vault shield with precision keyway.
 */
export function BrandMark({ size = 'md', tone = 'dark' }: BrandMarkProps) {
  const boxSize = size === 'sm' ? 'h-7 w-7' : 'h-8 w-8';
  const svgSize = size === 'sm' ? 'h-4 w-4' : 'h-[18px] w-[18px]';
  const containerClass =
    tone === 'dark'
      ? 'bg-[#1D4ED8] text-white ring-1 ring-inset ring-white/15'
      : 'bg-[#0B1220] text-white ring-1 ring-inset ring-slate-900/10';

  return (
    <span
      className={`inline-flex ${boxSize} shrink-0 items-center justify-center rounded-md ${containerClass}`}
      aria-hidden="true"
    >
      <svg
        viewBox="0 0 24 24"
        fill="none"
        className={svgSize}
        xmlns="http://www.w3.org/2000/svg"
      >
        <path
          d="M12 2.75L4.5 5.75V11.6C4.5 16.35 7.72 20.66 12 21.75C16.28 20.66 19.5 16.35 19.5 11.6V5.75L12 2.75Z"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinejoin="round"
        />
        <rect
          x="9.5"
          y="9.75"
          width="5"
          height="4.75"
          rx="1"
          stroke="currentColor"
          strokeWidth="1.6"
        />
        <path
          d="M12 14.5V16.25"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
        />
      </svg>
    </span>
  );
}

interface AuthShellProps {
  headline: string;
  subcopy: string;
  specs: Array<{ label: string; value: string }>;
  children: React.ReactNode;
}

/**
 * Shared split-screen enterprise authentication layout for Login, Registration,
 * and Password Recovery flows.
 */
export function AuthShell({ headline, subcopy, specs, children }: AuthShellProps) {
  return (
    <div className="grid min-h-screen grid-cols-1 bg-[#FAFAFC] lg:grid-cols-12">
      {/* Architectural Left Brand Panel */}
      <aside className="relative hidden flex-col justify-between overflow-hidden border-r border-slate-800/80 bg-[#0B1120] p-12 text-white lg:col-span-5 lg:flex xl:p-14">
        {/* Whisper-subtle geometric grid backdrop */}
        <svg
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full opacity-[0.06]"
        >
          <defs>
            <pattern
              id="tv-auth-grid"
              width="32"
              height="32"
              patternUnits="userSpaceOnUse"
            >
              <path
                d="M 32 0 L 0 0 0 32"
                fill="none"
                stroke="currentColor"
                strokeWidth="1"
              />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#tv-auth-grid)" />
        </svg>

        <div className="relative flex items-center gap-2.5">
          <BrandMark size="md" tone="dark" />
          <span className="font-display text-[17px] font-semibold tracking-tight text-white">
            TrustVault
          </span>
        </div>

        <div className="relative max-w-md space-y-8">
          <div className="space-y-4">
            <h1 className="font-display text-[30px] font-semibold leading-[1.2] tracking-[-0.025em] text-white">
              {headline}
            </h1>
            <p className="text-[14px] leading-relaxed text-slate-300/90">
              {subcopy}
            </p>
          </div>

          <dl className="divide-y divide-white/[0.08] border-y border-white/[0.08]">
            {specs.map((item) => (
              <div
                key={item.label}
                className="flex items-baseline justify-between gap-4 py-3 text-xs"
              >
                <dt className="font-medium text-slate-400">{item.label}</dt>
                <dd className="text-right font-medium text-slate-200">
                  {item.value}
                </dd>
              </div>
            ))}
          </dl>
        </div>

        <p className="relative text-xs text-slate-500">
          TrustVault · Secure Document Sharing Platform
        </p>
      </aside>

      {/* Right Authentication Workspace */}
      <main className="flex items-center justify-center px-4 py-10 sm:px-8 lg:col-span-7">
        <div className="w-full max-w-[420px]">
          <div className="mb-6 flex items-center gap-2.5 lg:hidden">
            <BrandMark size="sm" tone="light" />
            <span className="font-display text-base font-semibold tracking-tight text-[#0B1220]">
              TrustVault
            </span>
          </div>
          <div className="rounded-lg border border-slate-200/90 bg-white p-7 shadow-[0_1px_3px_rgba(11,18,32,0.04)] sm:p-8">
            {children}
          </div>
        </div>
      </main>
    </div>
  );
}
