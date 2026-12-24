import { Navigate, useLocation } from 'react-router';
import { Loader2, ShieldAlert, LogOut } from 'lucide-react';
import { useAuth } from '../../hooks/useAuth.js';

export function AuthLoadingScreen({ message = 'Verifying your campus session...' }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex min-h-screen items-center justify-center bg-slate-50 px-4"
    >
      <div className="flex flex-col items-center gap-3 rounded-2xl border border-slate-200 bg-white px-8 py-6 shadow-xs">
        <Loader2 className="h-7 w-7 animate-spin text-indigo-600" />
        <p className="text-sm font-medium text-slate-700">{message}</p>
      </div>
    </div>
  );
}

export default function ProtectedRoute({ children, requireDobVerified = true }) {
  const { isLoading, isAuthenticated, isDobVerified, isSuspended, signOut, isSigningOut } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return <AuthLoadingScreen />;
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  if (isSuspended) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-slate-50 px-4">
        <div className="w-full max-w-md rounded-2xl border border-rose-200 bg-white p-6 text-center shadow-xs sm:p-8">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-rose-50 text-rose-600">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <h1 className="mt-4 text-xl font-bold text-slate-900">Account Suspended</h1>
          <p className="mt-2 text-sm text-slate-600">
            Your access to the Campus Lost &amp; Found Portal has been suspended by an
            administrator. Please contact campus student affairs if you believe this is an error.
          </p>
          <button
            type="button"
            onClick={signOut}
            disabled={isSigningOut}
            className="mt-6 inline-flex items-center justify-center gap-2 rounded-xl bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-slate-800 disabled:opacity-60"
          >
            <LogOut className="h-4 w-4" />
            {isSigningOut ? 'Signing out...' : 'Sign out'}
          </button>
        </div>
      </main>
    );
  }

  if (requireDobVerified && !isDobVerified) {
    return <Navigate to="/verify-dob" state={{ from: location }} replace />;
  }

  return children;
}
