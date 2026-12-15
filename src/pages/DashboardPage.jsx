import { Link } from 'react-router';
import { CheckCircle2, LogOut, Shield, ShieldCheck, UserCheck } from 'lucide-react';
import { useAuth } from '../hooks/useAuth.js';
import { envConfig } from '../utils/env.js';

function getInitials(name, email) {
  const source = (name || email || 'S').trim();
  const parts = source.split(/\s+/);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

export default function DashboardPage() {
  const { user, profile, isAdmin, signOut, isSigningOut } = useAuth();

  const displayName = profile?.full_name || user?.user_metadata?.full_name || 'Student';
  const email = profile?.email || user?.email || '';
  const avatarUrl = profile?.avatar_url;
  const createdAtLabel = profile?.created_at
    ? new Date(profile.created_at).toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
      })
    : 'Verified';

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600 text-white">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-bold text-slate-900">Campus Lost &amp; Found</p>
              <p className="text-xs text-slate-500">{envConfig.campusName}</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {isAdmin && (
              <Link
                to="/admin"
                className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-700 transition hover:bg-indigo-100"
              >
                <Shield className="h-3.5 w-3.5" />
                Admin Console
              </Link>
            )}

            <button
              type="button"
              onClick={signOut}
              disabled={isSigningOut}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:opacity-60"
            >
              <LogOut className="h-3.5 w-3.5" />
              {isSigningOut ? 'Signing out...' : 'Sign out'}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-6 px-4 py-8 sm:px-6">
        <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-4">
              {avatarUrl ? (
                <img
                  src={avatarUrl}
                  alt={displayName}
                  referrerPolicy="no-referrer"
                  className="h-14 w-14 rounded-full border border-slate-200 object-cover"
                />
              ) : (
                <div className="flex h-14 w-14 items-center justify-center rounded-full bg-indigo-100 text-base font-bold text-indigo-700">
                  {getInitials(displayName, email)}
                </div>
              )}

              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-xl font-bold text-slate-900">Welcome, {displayName}</h1>
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 capitalize">
                    <UserCheck className="h-3.5 w-3.5" />
                    {profile?.role || 'student'}
                  </span>
                </div>
                <p className="mt-0.5 text-sm text-slate-600">{email}</p>
              </div>
            </div>

            <div className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-xs font-medium text-emerald-800">
              <CheckCircle2 className="h-4 w-4 text-emerald-600" />
              <span>College domain verified</span>
            </div>
          </div>

          <dl className="mt-6 grid grid-cols-1 gap-4 border-t border-slate-100 pt-5 text-sm sm:grid-cols-3">
            <div>
              <dt className="text-xs font-medium text-slate-500">Account Status</dt>
              <dd className="mt-1 font-semibold text-slate-900 capitalize">
                {profile?.status || 'active'}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Assigned Role</dt>
              <dd className="mt-1 font-semibold text-slate-900 capitalize">
                {profile?.role || 'student'}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Profile Created</dt>
              <dd className="mt-1 font-semibold text-slate-900">{createdAtLabel}</dd>
            </div>
          </dl>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs">
          <h2 className="text-base font-semibold text-slate-900">
            Student Dashboard Placeholder (Phase 2)
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
            Authentication, `@drngpasc.ac.in` email enforcement, session restoration, and
            role-protected routing are active. The full campus layout, lost/found reporting, smart
            matching, messaging, and ownership verification modules will be built in Phases 3–9.
          </p>
        </section>
      </main>
    </div>
  );
}
