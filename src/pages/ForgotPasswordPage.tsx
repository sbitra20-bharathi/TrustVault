import React, { useEffect, useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { GoogleAuthProvider, signInWithPopup, signOut } from 'firebase/auth';
import { ArrowLeft, Check } from 'lucide-react';
import { Alert } from '../components/Alert.tsx';
import { AuthShell } from '../components/BrandMark.tsx';
import { PasswordInput } from '../components/PasswordInput.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { auth } from '../lib/firebase.ts';
import {
  confirmPasswordReset,
  getApiErrorMessage,
  verifyGoogleRecoveryIdentity,
} from '../services/api.ts';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

type RecoveryStep = 'verify' | 'reset' | 'done';

const RECOVERY_SPECS = [
  { label: 'Identity Proof', value: 'Server-verified Google token' },
  { label: 'Reset Session', value: 'Single-use · Short-lived' },
  { label: 'Old Password', value: 'Not required after verification' },
  { label: 'Post-Reset', value: 'Active sessions revoked' },
];

const STEPS: Array<{ key: RecoveryStep; num: string; label: string }> = [
  { key: 'verify', num: '1', label: 'Verify Gmail' },
  { key: 'reset', num: '2', label: 'New Password' },
  { key: 'done', num: '3', label: 'Complete' },
];

export function ForgotPasswordPage() {
  const { user, refreshUser } = useAuth();
  const navigate = useNavigate();

  const [step, setStep] = useState<RecoveryStep>('verify');
  const [email, setEmail] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const hasMinLen = newPassword.length >= 8;
  const hasLetter = /[A-Za-z]/.test(newPassword);
  const hasNumber = /[0-9]/.test(newPassword);
  const passwordsMatch = Boolean(confirmPassword) && newPassword === confirmPassword;

  useEffect(() => {
    if (step !== 'done') return;
    const timer = window.setTimeout(() => {
      navigate('/login', {
        replace: true,
        state: { resetSuccess: 'Password Reset Successfully' },
      });
    }, 1500);
    return () => window.clearTimeout(timer);
  }, [step, navigate]);

  if (user && step !== 'done') {
    return <Navigate to="/" replace />;
  }

  const currentStepIndex = STEPS.findIndex((s) => s.key === step);

  const handleVerifyGmail = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);

    const trimmedEmail = email.trim().toLowerCase();
    if (!trimmedEmail) {
      setError('Please enter your registered Gmail address.');
      return;
    }
    if (!EMAIL_PATTERN.test(trimmedEmail)) {
      setError('Please enter a valid Gmail address.');
      return;
    }

    setSubmitting(true);
    try {
      await signOut(auth).catch(() => undefined);

      const provider = new GoogleAuthProvider();
      provider.setCustomParameters({
        login_hint: trimmedEmail,
        prompt: 'select_account',
      });

      const credential = await signInWithPopup(auth, provider);
      const idToken = await credential.user.getIdToken(true);

      await signOut(auth).catch(() => undefined);

      const data = await verifyGoogleRecoveryIdentity(trimmedEmail, idToken);
      if (!data.verified || !data.resetToken) {
        setError('Unable to verify Gmail ownership. Please try again.');
        return;
      }

      setEmail(trimmedEmail);
      setResetToken(data.resetToken);
      setInfo(data.message);
      setStep('reset');
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        setError('Google verification was cancelled. Please try again to verify your Gmail address.');
      } else if (code === 'auth/popup-blocked') {
        setError('Your browser blocked the Google verification popup. Please allow popups and try again.');
      } else {
        setError(
          getApiErrorMessage(err, 'Unable to verify Gmail ownership right now.')
        );
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!hasMinLen) {
      setError('Password must be at least 8 characters.');
      return;
    }
    if (!hasLetter) {
      setError('Password must contain at least one letter.');
      return;
    }
    if (!hasNumber) {
      setError('Password must contain at least one number.');
      return;
    }
    if (!confirmPassword) {
      setError('Please confirm your new password.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const data = await confirmPasswordReset(resetToken, newPassword, confirmPassword);
      setInfo(data.message || 'Password Reset Successfully');
      setNewPassword('');
      setConfirmPassword('');
      setResetToken('');
      setStep('done');
      await refreshUser();
    } catch (err) {
      setError(
        getApiErrorMessage(err, 'Unable to update your password. Please try again.')
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      headline="Recover access to your private vault safely."
      subcopy="Verify ownership of your registered Gmail address using Google authentication, then set a new password without needing your old password."
      specs={RECOVERY_SPECS}
    >
      <div className="space-y-6">
        {/* Clean horizontal step indicator */}
        <ol
          aria-label="Recovery steps"
          className="flex items-center justify-between gap-2 border-b border-slate-200/80 pb-4 text-xs"
        >
          {STEPS.map((item, idx) => {
            const isCompleted = idx < currentStepIndex || step === 'done';
            const isActive = idx === currentStepIndex && step !== 'done';
            return (
              <li
                key={item.key}
                className="flex min-w-0 items-center gap-1.5"
              >
                <span
                  className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-md font-mono text-[11px] font-medium ${
                    isCompleted
                      ? 'bg-emerald-50 text-emerald-700 ring-1 ring-inset ring-emerald-200'
                      : isActive
                        ? 'bg-[#1D4ED8] text-white'
                        : 'bg-slate-100 text-slate-500'
                  }`}
                >
                  {isCompleted ? <Check className="h-3 w-3" /> : item.num}
                </span>
                <span
                  className={`truncate font-medium ${
                    isActive
                      ? 'text-[#0B1220]'
                      : isCompleted
                        ? 'text-emerald-700'
                        : 'text-slate-400'
                  }`}
                >
                  {item.label}
                </span>
              </li>
            );
          })}
        </ol>

        <div className="space-y-1.5">
          <h2 className="font-display text-[21px] font-semibold tracking-[-0.02em] text-[#0B1220]">
            {step === 'verify' && 'Forgot your password?'}
            {step === 'reset' && 'Set a new password'}
            {step === 'done' && 'Password Reset Successfully'}
          </h2>
          <p className="text-[13.5px] text-slate-500">
            {step === 'verify' &&
              'Enter your registered Gmail address and verify ownership with Google to reset your password.'}
            {step === 'reset' &&
              `Verified ${email}. Enter and confirm your new password below.`}
            {step === 'done' &&
              'Your password has been updated. Redirecting you to the login page…'}
          </p>
        </div>

        {error && (
          <Alert variant="error" message={error} onDismiss={() => setError(null)} />
        )}

        {info && (
          <Alert
            variant="success"
            message={info}
            onDismiss={step === 'done' ? undefined : () => setInfo(null)}
          />
        )}

        {step === 'verify' && (
          <form onSubmit={handleVerifyGmail} noValidate className="space-y-4">
            <div>
              <label
                htmlFor="forgot-email"
                className="mb-1.5 block text-[13px] font-medium text-slate-700"
              >
                Registered Gmail address
              </label>
              <input
                id="forgot-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="yourname@gmail.com"
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-[13.5px] text-[#0B1220] transition-colors duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/15"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-md bg-[#1D4ED8] px-4 py-2 text-[13.5px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-60"
            >
              {submitting ? 'Verifying with Google…' : 'Verify Gmail & Continue'}
            </button>
          </form>
        )}

        {step === 'reset' && (
          <form onSubmit={handleResetPassword} noValidate className="space-y-4">
            <div>
              <label
                htmlFor="new-password"
                className="mb-1.5 block text-[13px] font-medium text-slate-700"
              >
                New Password
              </label>
              <PasswordInput
                id="new-password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => {
                  setNewPassword(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="At least 8 characters with letters and numbers"
              />
              <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                <span className={hasMinLen ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                  {hasMinLen ? 'Met:' : 'Required:'} 8+ characters
                </span>
                <span aria-hidden="true" className="text-slate-300">
                  ·
                </span>
                <span className={hasLetter ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                  Letter
                </span>
                <span aria-hidden="true" className="text-slate-300">
                  ·
                </span>
                <span className={hasNumber ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                  Number
                </span>
              </div>
            </div>

            <div>
              <label
                htmlFor="confirm-new-password"
                className="mb-1.5 block text-[13px] font-medium text-slate-700"
              >
                Confirm New Password
              </label>
              <PasswordInput
                id="confirm-new-password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="Re-enter your new password"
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
              disabled={submitting}
              className="w-full rounded-md bg-[#1D4ED8] px-4 py-2 text-[13.5px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-60"
            >
              {submitting ? 'Updating Password…' : 'Submit'}
            </button>
          </form>
        )}

        {step === 'done' && (
          <button
            type="button"
            onClick={() =>
              navigate('/login', {
                replace: true,
                state: { resetSuccess: 'Password Reset Successfully' },
              })
            }
            className="w-full rounded-md bg-[#1D4ED8] px-4 py-2 text-[13.5px] font-medium text-white transition-colors duration-150 hover:bg-[#1E40AF]"
          >
            Continue to Login
          </button>
        )}

        <div className="border-t border-slate-200/70 pt-4 text-center">
          <Link
            to="/login"
            className="inline-flex items-center gap-1.5 text-[13px] font-medium text-slate-600 transition-colors hover:text-[#1D4ED8]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Login
          </Link>
        </div>
      </div>
    </AuthShell>
  );
}
