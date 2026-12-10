import React, { useState } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Share2,
  Shield,
  Upload,
  User,
  Users,
  X,
} from 'lucide-react';
import { BrandMark } from './BrandMark.tsx';
import { useAuth } from '../context/AuthContext.tsx';

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  end?: boolean;
}

const PRIMARY_NAV: NavItem[] = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/documents', label: 'My Documents', icon: FileText },
  { to: '/upload', label: 'Upload Document', icon: Upload },
  { to: '/shared', label: 'Shared With Me', icon: Users },
  { to: '/share', label: 'Share Document', icon: Share2 },
  { to: '/audit', label: 'Audit Logs', icon: History },
];

const ACCOUNT_NAV: NavItem[] = [
  { to: '/profile', label: 'User Profile', icon: User },
  { to: '/admin', label: 'Admin Dashboard', icon: Shield },
];

const PAGE_TITLES: Record<string, string> = {
  '/': 'Dashboard',
  '/documents': 'My Documents',
  '/upload': 'Upload Document',
  '/shared': 'Shared With Me',
  '/share': 'Share Document',
  '/audit': 'Audit Logs',
  '/profile': 'User Profile',
  '/admin': 'Admin Dashboard',
};

export function Layout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const pageTitle = location.pathname.startsWith('/documents/')
    ? 'Document Details'
    : location.pathname.startsWith('/share/')
      ? 'Share Document'
      : PAGE_TITLES[location.pathname] || 'TrustVault';

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const initials = (user?.name || user?.email || 'U')
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() || '')
    .join('');

  const renderNavSection = (title: string, items: NavItem[]) => (
    <div>
      <p className="px-2.5 pb-2 text-[11px] font-medium tracking-[0.02em] text-slate-500">
        {title}
      </p>
      <ul className="space-y-0.5">
        {items.map((item) => {
          const Icon = item.icon;
          return (
            <li key={item.to}>
              <NavLink
                to={item.to}
                end={item.end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `group flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13.5px] font-medium transition-colors duration-150 whitespace-nowrap ${
                    isActive
                      ? 'bg-white/[0.09] text-white'
                      : 'text-slate-400 hover:bg-white/[0.05] hover:text-slate-100'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    <Icon
                      className={`h-4 w-4 shrink-0 transition-colors ${
                        isActive
                          ? 'text-[#60A5FA]'
                          : 'text-slate-500 group-hover:text-slate-300'
                      }`}
                    />
                    <span className="truncate">{item.label}</span>
                  </>
                )}
              </NavLink>
            </li>
          );
        })}
      </ul>
    </div>
  );

  const sidebarContent = (
    <div className="flex h-full flex-col bg-[#0B1120] text-slate-300">
      <div className="flex h-14 items-center justify-between border-b border-white/[0.08] px-4">
        <Link
          to="/"
          onClick={() => setMobileOpen(false)}
          className="flex items-center gap-2.5 text-white whitespace-nowrap shrink-0"
        >
          <BrandMark size="sm" tone="dark" />
          <span className="font-display text-[15.5px] font-semibold tracking-tight">
            TrustVault
          </span>
        </Link>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="rounded-md p-1.5 text-slate-400 transition-colors hover:bg-white/[0.08] hover:text-white lg:hidden"
          aria-label="Close navigation menu"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-5">
        {renderNavSection('Workspace', PRIMARY_NAV)}
        {renderNavSection('Account & Governance', ACCOUNT_NAV)}
      </nav>

      <div className="border-t border-white/[0.08] p-3.5">
        <div className="mb-3 flex items-center gap-2.5 px-1">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-white/[0.08] font-display text-xs font-semibold text-slate-200 ring-1 ring-inset ring-white/[0.08]">
            {initials}
          </div>
          <div className="min-w-0">
            <p className="truncate text-[13px] font-medium text-white">
              {user?.name}
            </p>
            <p className="truncate text-[11.5px] text-slate-400">
              {user?.email} · {user?.role === 'ADMIN' ? 'Admin' : 'Member'}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          className="flex w-full items-center justify-center gap-2 rounded-md border border-white/[0.1] bg-white/[0.03] px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors duration-150 hover:border-white/[0.18] hover:bg-white/[0.07] hover:text-white whitespace-nowrap"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#FAFAFC]">
      {/* Desktop Sidebar */}
      <aside className="hidden w-60 shrink-0 border-r border-slate-900 lg:block">
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-[#0B1120]/50"
            onClick={() => setMobileOpen(false)}
          />
          <div className="relative z-10 w-64 max-w-[82vw] shadow-xl">
            {sidebarContent}
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 border-b border-slate-200/90 bg-white px-4 sm:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-md p-1.5 text-slate-600 transition-colors hover:bg-slate-100 hover:text-[#0B1220] lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-[13.5px]">
              <span className="hidden font-medium text-slate-400 sm:inline">
                TrustVault
              </span>
              <span className="hidden text-slate-300 sm:inline">/</span>
              <h1 className="truncate font-display text-[15px] font-semibold text-[#0B1220]">
                {pageTitle}
              </h1>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-3">
            <Link
              to="/upload"
              className="inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-3.5 py-1.5 text-[13px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] whitespace-nowrap shrink-0"
            >
              <Upload className="h-3.5 w-3.5" />
              Upload Document
            </Link>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1180px] flex-1 px-4 py-6 sm:px-8 sm:py-8">
          {children}
        </main>
      </div>
    </div>
  );
}
