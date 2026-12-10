import type { NextFunction, Request, Response } from 'express';

interface RateWindowEntry {
  count: number;
  resetAt: number;
}

const DEFAULT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const MAX_TRACKED_KEYS = 10_000;

const loginIpStore = new Map<string, RateWindowEntry>();
const loginAccountFailedStore = new Map<string, RateWindowEntry>();
const registerIpStore = new Map<string, RateWindowEntry>();
const registerAccountStore = new Map<string, RateWindowEntry>();
const adminBootstrapIpStore = new Map<string, RateWindowEntry>();
const forgotPasswordIpStore = new Map<string, RateWindowEntry>();
const forgotPasswordAccountStore = new Map<string, RateWindowEntry>();
const verifyOtpIpStore = new Map<string, RateWindowEntry>();
const verifyOtpAccountStore = new Map<string, RateWindowEntry>();
const resetPasswordIpStore = new Map<string, RateWindowEntry>();

function readPositiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function getAuthRateLimitConfig() {
  return {
    windowMs: readPositiveIntEnv('AUTH_RATE_LIMIT_WINDOW_MS', DEFAULT_WINDOW_MS),
    loginIpMax: readPositiveIntEnv('AUTH_LOGIN_IP_MAX', 20),
    loginAccountFailedMax: readPositiveIntEnv('AUTH_LOGIN_ACCOUNT_MAX', 5),
    registerIpMax: readPositiveIntEnv('AUTH_REGISTER_IP_MAX', 10),
    registerAccountMax: readPositiveIntEnv('AUTH_REGISTER_ACCOUNT_MAX', 3),
    adminBootstrapIpMax: readPositiveIntEnv('ADMIN_BOOTSTRAP_IP_MAX', 5),
    forgotPasswordIpMax: readPositiveIntEnv('AUTH_FORGOT_IP_MAX', 10),
    forgotPasswordAccountMax: readPositiveIntEnv('AUTH_FORGOT_ACCOUNT_MAX', 3),
    verifyOtpIpMax: readPositiveIntEnv('AUTH_VERIFY_OTP_IP_MAX', 10),
    verifyOtpAccountMax: readPositiveIntEnv('AUTH_VERIFY_OTP_ACCOUNT_MAX', 5),
    resetPasswordIpMax: readPositiveIntEnv('AUTH_RESET_IP_MAX', 10),
  };
}

export function extractClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim().slice(0, 64);
  }
  return (req.ip || req.socket.remoteAddress || 'unknown').slice(0, 64);
}

function normalizeEmailFromBody(req: Request): string | null {
  const raw = req.body?.email;
  if (typeof raw !== 'string') return null;
  const normalized = raw.trim().toLowerCase();
  return normalized || null;
}

function pruneStoreIfNeeded(store: Map<string, RateWindowEntry>, now: number): void {
  if (store.size < MAX_TRACKED_KEYS) return;
  for (const [key, entry] of store.entries()) {
    if (entry.resetAt <= now) {
      store.delete(key);
    }
  }
}

function getActiveEntry(
  store: Map<string, RateWindowEntry>,
  key: string,
  now: number
): RateWindowEntry | null {
  const entry = store.get(key);
  if (!entry) return null;
  if (entry.resetAt <= now) {
    store.delete(key);
    return null;
  }
  return entry;
}

function incrementBucket(
  store: Map<string, RateWindowEntry>,
  key: string,
  windowMs: number,
  now: number
): RateWindowEntry {
  pruneStoreIfNeeded(store, now);
  const existing = getActiveEntry(store, key, now);
  if (existing) {
    existing.count += 1;
    return existing;
  }
  const fresh: RateWindowEntry = { count: 1, resetAt: now + windowMs };
  store.set(key, fresh);
  return fresh;
}

function sendRateLimitExceeded(
  res: Response,
  resetAt: number,
  limit: number,
  message: string
): void {
  const retryAfterSeconds = Math.max(1, Math.ceil((resetAt - Date.now()) / 1000));
  res.setHeader('Retry-After', String(retryAfterSeconds));
  res.setHeader('X-RateLimit-Limit', String(limit));
  res.setHeader('X-RateLimit-Remaining', '0');
  res.setHeader('X-RateLimit-Reset', String(Math.ceil(resetAt / 1000)));
  res.status(429).json({ error: message });
}

/**
 * Clears failed-login counters for a specific account after a successful login.
 */
export function clearFailedLoginAttempts(email: string): void {
  const key = email.trim().toLowerCase();
  if (key) {
    loginAccountFailedStore.delete(key);
  }
}

/**
 * Records a failed login attempt for an account (e.g. wrong password or unknown email).
 */
export function recordFailedLoginAttempt(email: string): void {
  const key = email.trim().toLowerCase();
  if (!key) return;
  const { windowMs } = getAuthRateLimitConfig();
  incrementBucket(loginAccountFailedStore, key, windowMs, Date.now());
}

/**
 * Server-side IP-based and account-based rate limiter for POST /api/auth/login.
 * - Blocks an IP once it exceeds loginIpMax requests per window.
 * - Blocks a specific account once it exceeds loginAccountFailedMax failed attempts per window.
 */
export function loginRateLimit(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const now = Date.now();
  const { windowMs, loginIpMax, loginAccountFailedMax } = getAuthRateLimitConfig();
  const ip = extractClientIp(req);
  const email = normalizeEmailFromBody(req);

  // 1. Check IP-based limit first
  const ipEntry = getActiveEntry(loginIpStore, ip, now);
  if (ipEntry && ipEntry.count >= loginIpMax) {
    sendRateLimitExceeded(
      res,
      ipEntry.resetAt,
      loginIpMax,
      'Too many login attempts from this IP address. Please try again later.'
    );
    return;
  }

  // 2. Check account-based failed-attempt limit before bcrypt verification
  if (email) {
    const accountEntry = getActiveEntry(loginAccountFailedStore, email, now);
    if (accountEntry && accountEntry.count >= loginAccountFailedMax) {
      sendRateLimitExceeded(
        res,
        accountEntry.resetAt,
        loginAccountFailedMax,
        'Too many failed login attempts for this account. Please try again later.'
      );
      return;
    }
  }

  // Count this attempt against the IP bucket
  const updatedIp = incrementBucket(loginIpStore, ip, windowMs, now);
  res.setHeader('X-RateLimit-Limit', String(loginIpMax));
  res.setHeader(
    'X-RateLimit-Remaining',
    String(Math.max(0, loginIpMax - updatedIp.count))
  );
  res.setHeader('X-RateLimit-Reset', String(Math.ceil(updatedIp.resetAt / 1000)));

  next();
}

/**
 * Server-side IP-based and account-based rate limiter for POST /api/auth/register.
 */
export function registerRateLimit(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const now = Date.now();
  const { windowMs, registerIpMax, registerAccountMax } = getAuthRateLimitConfig();
  const ip = extractClientIp(req);
  const email = normalizeEmailFromBody(req);

  // 1. Check IP-based registration limit
  const ipEntry = getActiveEntry(registerIpStore, ip, now);
  if (ipEntry && ipEntry.count >= registerIpMax) {
    sendRateLimitExceeded(
      res,
      ipEntry.resetAt,
      registerIpMax,
      'Too many registration attempts from this IP address. Please try again later.'
    );
    return;
  }

  // 2. Check account/email-based registration limit
  if (email) {
    const accountEntry = getActiveEntry(registerAccountStore, email, now);
    if (accountEntry && accountEntry.count >= registerAccountMax) {
      sendRateLimitExceeded(
        res,
        accountEntry.resetAt,
        registerAccountMax,
        'Too many registration attempts for this email address. Please try again later.'
      );
      return;
    }
  }

  const updatedIp = incrementBucket(registerIpStore, ip, windowMs, now);
  if (email) {
    incrementBucket(registerAccountStore, email, windowMs, now);
  }

  res.setHeader('X-RateLimit-Limit', String(registerIpMax));
  res.setHeader(
    'X-RateLimit-Remaining',
    String(Math.max(0, registerIpMax - updatedIp.count))
  );
  res.setHeader('X-RateLimit-Reset', String(Math.ceil(updatedIp.resetAt / 1000)));

  next();
}

/**
 * Server-side IP-based rate limiter for POST /api/admin/bootstrap to prevent
 * brute-forcing ADMIN_SETUP_SECRET.
 */
export function adminBootstrapRateLimit(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const now = Date.now();
  const { windowMs, adminBootstrapIpMax } = getAuthRateLimitConfig();
  const ip = extractClientIp(req);

  const ipEntry = getActiveEntry(adminBootstrapIpStore, ip, now);
  if (ipEntry && ipEntry.count >= adminBootstrapIpMax) {
    sendRateLimitExceeded(
      res,
      ipEntry.resetAt,
      adminBootstrapIpMax,
      'Too many administrator setup attempts. Please try again later.'
    );
    return;
  }

  const updatedIp = incrementBucket(adminBootstrapIpStore, ip, windowMs, now);
  res.setHeader('X-RateLimit-Limit', String(adminBootstrapIpMax));
  res.setHeader(
    'X-RateLimit-Remaining',
    String(Math.max(0, adminBootstrapIpMax - updatedIp.count))
  );
  res.setHeader('X-RateLimit-Reset', String(Math.ceil(updatedIp.resetAt / 1000)));

  next();
}

/**
 * Server-side IP-based and account-based rate limiter for POST /api/auth/forgot-password.
 */
export function forgotPasswordRateLimit(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const now = Date.now();
  const { windowMs, forgotPasswordIpMax, forgotPasswordAccountMax } =
    getAuthRateLimitConfig();
  const ip = extractClientIp(req);
  const email = normalizeEmailFromBody(req);

  const ipEntry = getActiveEntry(forgotPasswordIpStore, ip, now);
  if (ipEntry && ipEntry.count >= forgotPasswordIpMax) {
    sendRateLimitExceeded(
      res,
      ipEntry.resetAt,
      forgotPasswordIpMax,
      'Too many password reset requests from this IP address. Please try again later.'
    );
    return;
  }

  if (email) {
    const accountEntry = getActiveEntry(forgotPasswordAccountStore, email, now);
    if (accountEntry && accountEntry.count >= forgotPasswordAccountMax) {
      sendRateLimitExceeded(
        res,
        accountEntry.resetAt,
        forgotPasswordAccountMax,
        'Too many password reset requests for this email address. Please try again later.'
      );
      return;
    }
  }

  const updatedIp = incrementBucket(forgotPasswordIpStore, ip, windowMs, now);
  if (email) {
    incrementBucket(forgotPasswordAccountStore, email, windowMs, now);
  }

  res.setHeader('X-RateLimit-Limit', String(forgotPasswordIpMax));
  res.setHeader(
    'X-RateLimit-Remaining',
    String(Math.max(0, forgotPasswordIpMax - updatedIp.count))
  );
  res.setHeader('X-RateLimit-Reset', String(Math.ceil(updatedIp.resetAt / 1000)));

  next();
}

/**
 * Server-side IP-based and account-based rate limiter for POST /api/auth/verify-reset-otp.
 */
export function verifyResetOtpRateLimit(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const now = Date.now();
  const { windowMs, verifyOtpIpMax, verifyOtpAccountMax } = getAuthRateLimitConfig();
  const ip = extractClientIp(req);
  const email = normalizeEmailFromBody(req);

  const ipEntry = getActiveEntry(verifyOtpIpStore, ip, now);
  if (ipEntry && ipEntry.count >= verifyOtpIpMax) {
    sendRateLimitExceeded(
      res,
      ipEntry.resetAt,
      verifyOtpIpMax,
      'Too many verification attempts from this IP address. Please try again later.'
    );
    return;
  }

  if (email) {
    const accountEntry = getActiveEntry(verifyOtpAccountStore, email, now);
    if (accountEntry && accountEntry.count >= verifyOtpAccountMax) {
      sendRateLimitExceeded(
        res,
        accountEntry.resetAt,
        verifyOtpAccountMax,
        'Too many verification attempts for this email address. Please request a new code later.'
      );
      return;
    }
  }

  const updatedIp = incrementBucket(verifyOtpIpStore, ip, windowMs, now);
  if (email) {
    incrementBucket(verifyOtpAccountStore, email, windowMs, now);
  }

  res.setHeader('X-RateLimit-Limit', String(verifyOtpIpMax));
  res.setHeader(
    'X-RateLimit-Remaining',
    String(Math.max(0, verifyOtpIpMax - updatedIp.count))
  );
  res.setHeader('X-RateLimit-Reset', String(Math.ceil(updatedIp.resetAt / 1000)));

  next();
}

/**
 * Server-side IP-based rate limiter for password reset submission.
 */
export function resetPasswordRateLimit(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const now = Date.now();
  const { windowMs, resetPasswordIpMax } = getAuthRateLimitConfig();
  const ip = extractClientIp(req);

  const ipEntry = getActiveEntry(resetPasswordIpStore, ip, now);
  if (ipEntry && ipEntry.count >= resetPasswordIpMax) {
    sendRateLimitExceeded(
      res,
      ipEntry.resetAt,
      resetPasswordIpMax,
      'Too many password reset attempts. Please try again later.'
    );
    return;
  }

  const updatedIp = incrementBucket(resetPasswordIpStore, ip, windowMs, now);
  res.setHeader('X-RateLimit-Limit', String(resetPasswordIpMax));
  res.setHeader(
    'X-RateLimit-Remaining',
    String(Math.max(0, resetPasswordIpMax - updatedIp.count))
  );
  res.setHeader('X-RateLimit-Reset', String(Math.ceil(updatedIp.resetAt / 1000)));

  next();
}

/**
 * Resets all in-memory rate limit buckets (intended for automated test isolation).
 */
export function resetAllRateLimits(): void {
  loginIpStore.clear();
  loginAccountFailedStore.clear();
  registerIpStore.clear();
  registerAccountStore.clear();
  adminBootstrapIpStore.clear();
  forgotPasswordIpStore.clear();
  forgotPasswordAccountStore.clear();
  verifyOtpIpStore.clear();
  verifyOtpAccountStore.clear();
  resetPasswordIpStore.clear();
}
