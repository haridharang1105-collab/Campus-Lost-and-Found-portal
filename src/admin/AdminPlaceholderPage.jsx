import { Link } from 'react-router';
import { ArrowLeft, LogOut, Shield } from 'lucide-react';
import { useAuth } from '../hooks/useAuth.js';

export default function AdminPlaceholderPage() {
  const { profile, signOut, isSigningOut } = useAuth();

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-10 text-slate-900">
      <div className="mx-auto max-w-3xl space-y-6">
        <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs sm:p-8">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
                <Shield className="h-6 w-6" />
              </div>
              <div>
                <p className="text-xs font-semibold tracking-wider text-indigo-600 uppercase">
                  Administrator Access Verified
                </p>
                <h1 className="text-xl font-bold text-slate-900">Admin Console (Phase 2 Guard)</h1>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <Link
                to="/dashboard"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Student View
              </Link>
              <button
                type="button"
                onClick={signOut}
                disabled={isSigningOut}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-slate-800 disabled:opacity-60"
              >
                <LogOut className="h-3.5 w-3.5" />
                {isSigningOut ? 'Signing out...' : 'Sign out'}
              </button>
            </div>
          </div>

          <p className="mt-4 text-sm text-slate-600">
            Signed in as <strong>{profile?.email}</strong> with verified database role{' '}
            <code>{profile?.role}</code>. Full moderation, analytics, and user management tools will
            be implemented in Phase 8.
          </p>
        </div>
      </div>
    </main>
  );
}
