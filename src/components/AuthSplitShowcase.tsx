import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { BrandMark } from './BrandMark.tsx';
import shieldVaultIllustration from '../assets/images/trustvault_3d_shield_vault_1796743198918.jpg';

interface AuthSplitShowcaseProps {
  mode: 'login' | 'signup';
  children: React.ReactNode;
}

/**
 * Full-height 50/50 split-screen enterprise authentication layout for
 * TrustVault Login and Registration pages.
 * - Desktop / Tablet (>= 768px): True two-column 50% / 50% full-height split.
 * - Mobile (< 768px): Stacks the dark navy showcase cleanly above the white form.
 */
export function AuthSplitShowcase({ mode, children }: AuthSplitShowcaseProps) {
  const [imageError, setImageError] = useState(false);

  return (
    <div className="flex min-h-screen w-full flex-col bg-white md:grid md:grid-cols-2">
      {/* LEFT SECTION — 50% Full-Height Dark Navy Security Showcase */}
      <aside className="relative flex w-full flex-col justify-between overflow-hidden bg-[#060F22] px-6 py-8 text-white sm:px-10 md:min-h-screen md:border-r md:border-slate-800/80 md:px-8 md:py-9 lg:px-12 lg:py-10 xl:px-16 xl:py-12">
        {/* Subtle architectural coordinate grid */}
        <svg
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full opacity-[0.045]"
        >
          <defs>
            <pattern
              id="tv-split-grid"
              width="40"
              height="40"
              patternUnits="userSpaceOnUse"
            >
              <path
                d="M 40 0 L 0 0 0 40"
                fill="none"
                stroke="currentColor"
                strokeWidth="1"
              />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#tv-split-grid)" />
        </svg>

        {/* Restrained sapphire ambient light behind the vault illustration */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute left-1/2 top-[42%] h-[420px] w-[420px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-[#1D4ED8]/15 blur-3xl"
        />

        {/* Top Branding */}
        <div className="relative flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <BrandMark size="md" tone="dark" />
            <span className="font-display text-[18px] font-semibold tracking-tight text-white">
              TrustVault
            </span>
          </div>

          {/* Mobile quick switch link */}
          <div className="text-xs text-slate-300 md:hidden whitespace-nowrap">
            {mode === 'login' ? (
              <Link
                to="/signup"
                className="font-medium text-blue-300 transition-colors hover:text-white hover:underline"
              >
                Create account
              </Link>
            ) : (
              <Link
                to="/login"
                className="font-medium text-blue-300 transition-colors hover:text-white hover:underline"
              >
                Sign in
              </Link>
            )}
          </div>
        </div>

        {/* Center 3D Shield / Vault Illustration & Headline */}
        <div className="relative mx-auto my-7 flex w-full max-w-[460px] flex-col items-center text-center md:my-8 md:items-start md:text-left">
          <div className="w-full max-w-[260px] overflow-hidden rounded-2xl border border-blue-400/15 bg-[#040C1B] shadow-[0_24px_60px_rgba(2,6,23,0.65)] sm:max-w-[310px] md:max-w-[420px]">
            {!imageError ? (
              <img
                src={shieldVaultIllustration}
                alt="3D abstract cybersecurity shield protecting an encrypted digital vault"
                referrerPolicy="no-referrer"
                onError={() => setImageError(true)}
                className="aspect-[4/3] w-full object-cover"
              />
            ) : (
              <div className="flex aspect-[4/3] w-full items-center justify-center bg-[#040C1B] p-10">
                <svg
                  viewBox="0 0 320 240"
                  fill="none"
                  className="h-full w-full max-w-[240px]"
                  aria-hidden="true"
                >
                  <path
                    d="M160 22L66 58V126C66 182 105 218 160 230C215 218 254 182 254 126V58L160 22Z"
                    stroke="#60A5FA"
                    strokeOpacity="0.6"
                    strokeWidth="2"
                  />
                  <rect
                    x="126"
                    y="104"
                    width="68"
                    height="56"
                    rx="8"
                    fill="#1D4ED8"
                    fillOpacity="0.24"
                    stroke="#93C5FD"
                    strokeOpacity="0.7"
                    strokeWidth="1.75"
                  />
                  <path
                    d="M140 104V88C140 77 149 68 160 68C171 68 180 77 180 88V104"
                    stroke="#93C5FD"
                    strokeOpacity="0.7"
                    strokeWidth="1.75"
                  />
                </svg>
              </div>
            )}
          </div>

          <div className="mt-6 space-y-3 md:mt-8">
            <h1 className="font-display text-[24px] font-semibold leading-[1.18] tracking-[-0.025em] text-white sm:text-[28px] md:text-[26px] lg:text-[32px] xl:text-[36px]">
              Your Documents. Your Security. Your Control.
            </h1>
            <p className="max-w-[430px] text-[13.5px] leading-relaxed text-slate-300/90 md:text-[14.5px]">
              Private document storage and sharing with server-enforced
              permissions, instant access revocation, and a tamper-evident
              SHA-256 audit ledger.
            </p>
          </div>
        </div>

        {/* Bottom Quiet Security Footer (Desktop/Tablet) */}
        <div className="relative hidden flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] pt-5 text-xs text-slate-400 md:flex">
          <span>TrustVault Enterprise Security</span>
          <span className="text-slate-400/90">
            Private storage · Zero public links · Hash-chained audit log
          </span>
        </div>
      </aside>

      {/* RIGHT SECTION — 50% Clean White Authentication Form Workspace */}
      <main className="flex w-full flex-1 flex-col justify-between bg-white px-6 py-8 sm:px-10 md:min-h-screen md:px-8 md:py-9 lg:px-14 lg:py-10 xl:px-20">
        {/* Top-Right Switch Link (Desktop/Tablet) */}
        <div className="hidden items-center justify-end md:flex">
          <div className="text-[13px] text-slate-500 whitespace-nowrap">
            {mode === 'login' ? (
              <>
                <span>New to TrustVault? </span>
                <Link
                  to="/signup"
                  className="font-medium text-[#1D4ED8] transition-colors hover:text-[#1E40AF] hover:underline"
                >
                  Create account
                </Link>
              </>
            ) : (
              <>
                <span>Already registered? </span>
                <Link
                  to="/login"
                  className="font-medium text-[#1D4ED8] transition-colors hover:text-[#1E40AF] hover:underline"
                >
                  Sign in
                </Link>
              </>
            )}
          </div>
        </div>

        {/* Centered Form Column */}
        <div className="mx-auto my-auto w-full max-w-[400px] py-4 md:py-8">
          {children}
        </div>

        {/* Quiet Bottom Security Note */}
        <div className="pt-4 text-center text-xs text-slate-400 md:text-left">
          Protected by bcrypt hashing and server-verified HttpOnly sessions.
        </div>
      </main>
    </div>
  );
}
