import { useEffect } from 'react';
import { Navigate, useLocation } from 'react-router';
import { AlertCircle, AlertTriangle, Loader2, Lock, ShieldCheck, X } from 'lucide-react';
import { useAuth } from '../hooks/useAuth.js';
import { envConfig } from '../utils/env.js';
import { AUTH_ERROR_CODES } from '../features/authentication/authErrors.js';
import {
  buildLocationPath,
  clearAuthRedirect,
  DEFAULT_AUTH_REDIRECT,
  sanitizeRedirectPath,
  saveAuthRedirect,
} from '../features/authentication/redirectStorage.js';
import { AuthLoadingScreen } from '../features/authentication/ProtectedRoute.jsx';

function GoogleLogo() {
  return (
    <svg className="h-5 w-5 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
      />
      <path
        fill="#FBBC05"
        d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
      />
      <path
        fill="#EA4335"
        d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
      />
    </svg>
  );
}

export default function LoginPage() {
  const {
    isLoading,
    isAuthenticated,
    isSupabaseConfigured,
    authError,
    isSigningIn,
    signInWithGoogle,
    clearAuthError,
  } = useAuth();
  const location = useLocation();
  const fromPath = buildLocationPath(location.state?.from);
  const redirectTarget = sanitizeRedirectPath(fromPath, DEFAULT_AUTH_REDIRECT);

  function handleGoogleSignIn() {
    if (fromPath) {
      saveAuthRedirect(fromPath);
    } else {
      clearAuthRedirect();
    }
    signInWithGoogle();
  }

  useEffect(() => {
    document.title = `Sign In — ${envConfig.campusName} Lost & Found Portal`;
  }, []);

  if (isLoading) {
    return <AuthLoadingScreen message="Checking campus session..." />;
  }

  if (isAuthenticated) {
    return <Navigate to={redirectTarget} replace />;
  }

  const domainDisplay =
    envConfig.allowedDomains.length > 0
      ? envConfig.allowedDomains.map((d) => `@${d}`).join(', ')
      : '@drngpasc.ac.in';

  const isDomainError = authError?.code === AUTH_ERROR_CODES.UNAUTHORIZED_DOMAIN;
  const isCancelNotice = authError?.code === AUTH_ERROR_CODES.OAUTH_CANCELLED;

  return (
    <main className="flex min-h-screen flex-col justify-center bg-slate-50 px-4 py-12 text-slate-900">
      <div className="mx-auto w-full max-w-md space-y-6">
        <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs sm:p-8">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <p className="text-xs font-semibold tracking-wider text-indigo-600 uppercase">
                {envConfig.campusName}
              </p>
              <h1 className="text-xl font-bold tracking-tight text-slate-900">
                Campus Lost &amp; Found Portal
              </h1>
            </div>
          </div>

          <p className="mt-4 text-sm leading-relaxed text-slate-600">
            Report lost or found belongings, review smart match suggestions, and verify item
            handovers securely with verified students on campus.
          </p>

          <div className="mt-5 flex items-center gap-2 rounded-xl border border-indigo-100 bg-indigo-50/60 px-3.5 py-2.5 text-xs font-medium text-indigo-800">
            <Lock className="h-4 w-4 shrink-0 text-indigo-600" />
            <span>
              Exclusive access for verified <strong>{domainDisplay}</strong> Google accounts.
            </span>
          </div>

          {!isSupabaseConfigured && (
            <div
              role="alert"
              className="mt-5 flex items-start gap-3 rounded-xl border border-amber-200 bg-amber-50 p-3.5 text-sm text-amber-900"
            >
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
              <div>
                <p className="font-semibold">Supabase Configuration Required</p>
                <p className="mt-0.5 text-xs leading-relaxed text-amber-800">
                  Copy <code>.env.example</code> to <code>.env</code> and provide your{' '}
                  <code>VITE_SUPABASE_URL</code> and <code>VITE_SUPABASE_PUBLISHABLE_KEY</code> to
                  enable Google sign-in.
                </p>
              </div>
            </div>
          )}

          {authError && (
            <div
              role="alert"
              className={`mt-5 flex items-start justify-between gap-3 rounded-xl border p-3.5 text-sm ${
                isCancelNotice
                  ? 'border-amber-200 bg-amber-50 text-amber-900'
                  : 'border-rose-200 bg-rose-50 text-rose-900'
              }`}
            >
              <div className="flex items-start gap-2.5">
                {isCancelNotice ? (
                  <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
                ) : (
                  <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" />
                )}
                <div>
                  <p className="font-semibold">{authError.title}</p>
                  <p className="mt-0.5 text-xs leading-relaxed opacity-90">{authError.message}</p>
                  {isDomainError && (
                    <p className="mt-1.5 text-xs font-medium">
                      Tip: Choose your college account (e.g. <code>rollno@drngpasc.ac.in</code>) on
                      the Google account chooser.
                    </p>
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={clearAuthError}
                aria-label="Dismiss alert"
                className="rounded-lg p-1 opacity-70 transition hover:bg-black/5 hover:opacity-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          <div className="mt-6">
            <button
              type="button"
              onClick={handleGoogleSignIn}
              disabled={!isSupabaseConfigured || isSigningIn}
              className="flex w-full items-center justify-center gap-3 rounded-xl border border-slate-300 bg-white px-4 py-3 text-sm font-semibold text-slate-800 shadow-2xs transition hover:bg-slate-50 focus-visible:ring-2 focus-visible:ring-indigo-500 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isSigningIn ? (
                <>
                  <Loader2 className="h-5 w-5 animate-spin text-indigo-600" />
                  <span>Redirecting to Google...</span>
                </>
              ) : (
                <>
                  <GoogleLogo />
                  <span>Continue with Google</span>
                </>
              )}
            </button>
          </div>

          <p className="mt-4 text-center text-xs text-slate-500">
            Personal Gmail accounts are automatically blocked at server verification.
          </p>
        </div>
      </div>
    </main>
  );
}
