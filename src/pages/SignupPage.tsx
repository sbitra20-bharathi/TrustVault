import React, { useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { Check, Lock, Mail, User } from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { AuthSplitShowcase } from '../components/AuthSplitShowcase.tsx';
import { PasswordInput } from '../components/PasswordInput.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { getApiErrorMessage } from '../services/api.ts';

function GoogleGlyph() {
  return (
    <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.3h6.45a5.52 5.52 0 0 1-2.39 3.62v3h3.87c2.26-2.08 3.56-5.15 3.56-8.65Z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.07 7.93-2.9l-3.87-3c-1.07.72-2.45 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.95H1.28v3.1A12 12 0 0 0 12 24Z"
      />
      <path
        fill="#FBBC05"
        d="M5.28 14.3a7.21 7.21 0 0 1 0-4.6V6.6H1.28a12 12 0 0 0 0 10.8l4-3.1Z"
      />
      <path
        fill="#EA4335"
        d="M12 4.75c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.28 6.6l4 3.1c.95-2.84 3.6-4.95 6.72-4.95Z"
      />
    </svg>
  );
}

export function SignupPage() {
  const { user, registerWithPassword, loginWithGoogle } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [googleSubmitting, setGoogleSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (user) {
    return <Navigate to="/" replace />;
  }

  const hasMinLen = password.length >= 8;
  const hasLetter = /[A-Za-z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const passwordsMatch = Boolean(confirmPassword) && password === confirmPassword;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      await registerWithPassword(name, email, password);
      navigate('/', { replace: true });
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to create your account.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleGoogle = async () => {
    setError(null);
    setGoogleSubmitting(true);
    try {
      await loginWithGoogle();
      navigate('/', { replace: true });
    } catch (err) {
      setError(getApiErrorMessage(err, 'Google sign-in failed.'));
    } finally {
      setGoogleSubmitting(false);
    }
  };

  return (
    <AuthSplitShowcase mode="signup">
      <div className="space-y-6">
        <div className="space-y-2">
          <h2 className="font-display text-[26px] font-semibold tracking-[-0.025em] text-[#0B1220]">
            Create your account
          </h2>
          <p className="text-[14px] leading-relaxed text-slate-500">
            Uploaded documents stay private by default until you explicitly share them.
          </p>
        </div>

        {error && (
          <Alert variant="error" message={error} onDismiss={() => setError(null)} />
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="signup-name"
              className="mb-1.5 block text-[13px] font-medium text-slate-700"
            >
              Full name
            </label>
            <div className="relative">
              <span
                aria-hidden="true"
                className="pointer-events-none absolute inset-y-0 left-0 flex w-10 items-center justify-center text-slate-400"
              >
                <User className="h-4 w-4" />
              </span>
              <input
                id="signup-name"
                type="text"
                required
                minLength={2}
                autoComplete="name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Alex Rivera"
                className="w-full rounded-md border border-slate-300 bg-white py-2.5 pl-10 pr-3.5 text-[13.5px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="signup-email"
              className="mb-1.5 block text-[13px] font-medium text-slate-700"
            >
              Email address
            </label>
            <div className="relative">
              <span
                aria-hidden="true"
                className="pointer-events-none absolute inset-y-0 left-0 flex w-10 items-center justify-center text-slate-400"
              >
                <Mail className="h-4 w-4" />
              </span>
              <input
                id="signup-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@company.com"
                className="w-full rounded-md border border-slate-300 bg-white py-2.5 pl-10 pr-3.5 text-[13.5px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="signup-password"
              className="mb-1.5 block text-[13px] font-medium text-slate-700"
            >
              Password
            </label>
            <PasswordInput
              id="signup-password"
              required
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="At least 8 characters with letters and numbers"
              leadingIcon={<Lock className="h-4 w-4" />}
            />
            <div className="mt-2 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
              <span
                className={`inline-flex items-center gap-1 ${
                  hasMinLen ? 'font-medium text-emerald-700' : 'text-slate-500'
                }`}
              >
                {hasMinLen && <Check className="h-3 w-3" aria-hidden="true" />}
                8+ characters
              </span>
              <span aria-hidden="true" className="text-slate-300">
                ·
              </span>
              <span
                className={`inline-flex items-center gap-1 ${
                  hasLetter ? 'font-medium text-emerald-700' : 'text-slate-500'
                }`}
              >
                {hasLetter && <Check className="h-3 w-3" aria-hidden="true" />}
                Letter
              </span>
              <span aria-hidden="true" className="text-slate-300">
                ·
              </span>
              <span
                className={`inline-flex items-center gap-1 ${
                  hasNumber ? 'font-medium text-emerald-700' : 'text-slate-500'
                }`}
              >
                {hasNumber && <Check className="h-3 w-3" aria-hidden="true" />}
                Number
              </span>
            </div>
          </div>

          <div>
            <label
              htmlFor="signup-confirm"
              className="mb-1.5 block text-[13px] font-medium text-slate-700"
            >
              Confirm password
            </label>
            <PasswordInput
              id="signup-confirm"
              required
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Repeat your password"
              leadingIcon={<Lock className="h-4 w-4" />}
            />
            {confirmPassword && (
              <p
                className={`mt-1.5 text-xs font-medium ${
                  passwordsMatch ? 'text-emerald-700' : 'text-red-600'
                }`}
              >
                {passwordsMatch ? 'Passwords match' : 'Passwords do not match'}
              </p>
            )}
          </div>

          <button
            type="submit"
            disabled={submitting || googleSubmitting}
            className="mt-1 flex w-full items-center justify-center rounded-md bg-[#1D4ED8] px-4 py-2.5 text-[14px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting ? 'Creating account…' : 'Create Account'}
          </button>
        </form>

        <div className="relative flex items-center">
          <div className="flex-grow border-t border-slate-200" />
          <span className="mx-3 text-xs text-slate-400">or continue with</span>
          <div className="flex-grow border-t border-slate-200" />
        </div>

        <button
          type="button"
          onClick={handleGoogle}
          disabled={submitting || googleSubmitting}
          className="flex w-full items-center justify-center gap-2.5 rounded-md border border-slate-300 bg-white px-4 py-2.5 text-[13.5px] font-medium text-slate-700 transition-colors duration-150 hover:border-slate-400 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <GoogleGlyph />
          <span>{googleSubmitting ? 'Connecting to Google…' : 'Sign up with Google'}</span>
        </button>

        <p className="pt-1 text-center text-[13.5px] text-slate-600">
          Already have an account?{' '}
          <Link
            to="/login"
            className="font-medium text-[#1D4ED8] transition-colors hover:text-[#1E40AF] hover:underline"
          >
            Sign in
          </Link>
        </p>
      </div>
    </AuthSplitShowcase>
  );
}
