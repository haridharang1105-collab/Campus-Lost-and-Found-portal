import { Link } from 'react-router';
import { ShieldBan, ArrowLeft } from 'lucide-react';
import { useAuth } from '../../hooks/useAuth.js';
import ProtectedRoute from './ProtectedRoute.jsx';

export default function AdminRoute({ children }) {
  const { isLoading, isAdmin } = useAuth();

  return (
    <ProtectedRoute>
      {isLoading ? null : isAdmin ? (
        children
      ) : (
        <main className="flex min-h-screen items-center justify-center bg-slate-50 px-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 text-center shadow-xs sm:p-8">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-amber-50 text-amber-600">
              <ShieldBan className="h-6 w-6" />
            </div>
            <h1 className="mt-4 text-xl font-bold text-slate-900">Admin Access Required</h1>
            <p className="mt-2 text-sm text-slate-600">
              You do not have administrator permissions to view this area.
            </p>
            <Link
              to="/dashboard"
              className="mt-6 inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-700"
            >
              <ArrowLeft className="h-4 w-4" />
              Back to Student Dashboard
            </Link>
          </div>
        </main>
      )}
    </ProtectedRoute>
  );
}
