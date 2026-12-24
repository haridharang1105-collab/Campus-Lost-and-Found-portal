import { useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router';
import { AlertCircle, CalendarCheck2, Loader2, LogOut, ShieldCheck } from 'lucide-react';
import { useAuth } from '../hooks/useAuth.js';
import { verifyDob as defaultVerifyDob } from '../services/authService.js';
import {
  buildLocationPath,
  DEFAULT_AUTH_REDIRECT,
  sanitizeRedirectPath,
} from '../features/authentication/redirectStorage.js';

export default function VerifyDobPage({ verifyDobFn = defaultVerifyDob }) {
  const { user, profile, isDobVerified, refreshProfile, signOut, isSigningOut } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  const [dob, setDob] = useState('');
  const [error, setError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const fromPath = buildLocationPath(location.state?.from);
  const redirectTarget = sanitizeRedirectPath(fromPath, DEFAULT_AUTH_REDIRECT);

  if (isDobVerified) {
    return <Navigate to={redirectTarget} replace />;
  }

  const maxDobYear = new Date().getUTCFullYear() - 15;
  const maxDob = `${maxDobYear}-12-31`;

  async function handleSubmit(event) {
    event.preventDefault();
    setError('');

    if (!/^\d{4}-\d{2}-\d{2}$/.test(dob.trim())) {
      setError('Please enter a valid date of birth (YYYY-MM-DD).');
      return;
    }

    setIsSubmitting(true);
    try {
      await verifyDobFn(dob.trim());
      if (typeof refreshProfile === 'function') {
        await refreshProfile();
      }
      navigate(redirectTarget, { replace: true });
    } catch (err) {
      setError(
        err?.message ||
          'Date of birth could not be verified. Please check your entry or contact campus student affairs.'
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  const email = profile?.email || user?.email || '';

  return (
    <main className="flex min-h-screen flex-col justify-center bg-slate-50 px-4 py-12 text-slate-900">
      <div className="mx-auto w-full max-w-md">
        <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs sm:p-8">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <p className="text-xs font-semibold tracking-wider text-indigo-600 uppercase">
                Student Verification
              </p>
              <h1 className="text-xl font-bold tracking-tight text-slate-900">
                Verify Date of Birth
              </h1>
            </div>
          </div>

          <p className="mt-4 text-sm leading-relaxed text-slate-600">
            Confirm your official college date of birth for{' '}
            <span className="font-semibold text-slate-900">{email}</span> to complete sign-in.
          </p>

          {error && (
            <div
              role="alert"
              className="mt-5 flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-sm text-rose-900"
            >
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" />
              <p className="text-xs leading-relaxed">{error}</p>
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label htmlFor="dob-input" className="block text-xs font-semibold text-slate-700">
                Date of Birth
              </label>
              <input
                id="dob-input"
                type="date"
                required
                min="1970-01-01"
                max={maxDob}
                value={dob}
                onChange={(e) => setDob(e.target.value)}
                disabled={isSubmitting}
                className="mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 shadow-2xs focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none disabled:opacity-60"
              />
            </div>

            <button
              type="submit"
              disabled={isSubmitting || !dob}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white shadow-2xs transition hover:bg-indigo-700 focus-visible:ring-2 focus-visible:ring-indigo-500 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isSubmitting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Verifying...</span>
                </>
              ) : (
                <>
                  <CalendarCheck2 className="h-4 w-4" />
                  <span>Verify &amp; Continue</span>
                </>
              )}
            </button>
          </form>

          <div className="mt-6 border-t border-slate-100 pt-4 text-center">
            <button
              type="button"
              onClick={signOut}
              disabled={isSigningOut || isSubmitting}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 transition hover:text-slate-900 disabled:opacity-60"
            >
              <LogOut className="h-3.5 w-3.5" />
              {isSigningOut ? 'Signing out...' : 'Sign out and use another account'}
            </button>
          </div>
        </div>
      </div>
    </main>
  );
}
