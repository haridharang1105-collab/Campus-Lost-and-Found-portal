import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { AuthContext } from '../../context/AuthContext.jsx';
import ProtectedRoute from './ProtectedRoute.jsx';
import AdminRoute from './AdminRoute.jsx';

function renderWithAuth(authValue, initialPath = '/protected') {
  return render(
    <AuthContext.Provider value={authValue}>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/login" element={<div>Login Screen</div>} />
          <Route path="/verify-dob" element={<div>Verify DOB Screen</div>} />
          <Route
            path="/protected"
            element={
              <ProtectedRoute>
                <div>Protected Student Content</div>
              </ProtectedRoute>
            }
          />
          <Route
            path="/admin"
            element={
              <AdminRoute>
                <div>Secret Admin Panel</div>
              </AdminRoute>
            }
          />
        </Routes>
      </MemoryRouter>
    </AuthContext.Provider>
  );
}

describe('ProtectedRoute and AdminRoute', () => {
  it('renders loading screen without exposing protected content while session resolves', () => {
    renderWithAuth(
      {
        isLoading: true,
        isAuthenticated: false,
        isDobVerified: false,
        isAdmin: false,
        isSuspended: false,
        signOut: vi.fn(),
        isSigningOut: false,
      },
      '/protected'
    );

    expect(screen.getByRole('status')).toHaveTextContent(/Verifying your campus session/i);
    expect(screen.queryByText('Protected Student Content')).not.toBeInTheDocument();
  });

  it('redirects unauthenticated users to /login', () => {
    renderWithAuth(
      {
        isLoading: false,
        isAuthenticated: false,
        isDobVerified: false,
        isAdmin: false,
        isSuspended: false,
        signOut: vi.fn(),
        isSigningOut: false,
      },
      '/protected'
    );

    expect(screen.getByText('Login Screen')).toBeInTheDocument();
    expect(screen.queryByText('Protected Student Content')).not.toBeInTheDocument();
  });

  it('blocks suspended students from viewing protected routes', () => {
    renderWithAuth(
      {
        isLoading: false,
        isAuthenticated: true,
        isDobVerified: true,
        isAdmin: false,
        isSuspended: true,
        signOut: vi.fn(),
        isSigningOut: false,
      },
      '/protected'
    );

    expect(screen.getByText(/Account Suspended/i)).toBeInTheDocument();
    expect(screen.queryByText('Protected Student Content')).not.toBeInTheDocument();
  });

  it('blocks regular students from accessing admin-only routes', () => {
    renderWithAuth(
      {
        isLoading: false,
        isAuthenticated: true,
        isDobVerified: true,
        isAdmin: false,
        isSuspended: false,
        signOut: vi.fn(),
        isSigningOut: false,
      },
      '/admin'
    );

    expect(screen.getByText(/Admin Access Required/i)).toBeInTheDocument();
    expect(screen.queryByText('Secret Admin Panel')).not.toBeInTheDocument();
  });

  it('allows verified active admins to access admin routes', () => {
    renderWithAuth(
      {
        isLoading: false,
        isAuthenticated: true,
        isDobVerified: true,
        isAdmin: true,
        isSuspended: false,
        signOut: vi.fn(),
        isSigningOut: false,
      },
      '/admin'
    );

    expect(screen.getByText('Secret Admin Panel')).toBeInTheDocument();
  });

  it('redirects authenticated users without DOB verification to /verify-dob', () => {
    renderWithAuth(
      {
        isLoading: false,
        isAuthenticated: true,
        isDobVerified: false,
        isAdmin: false,
        isSuspended: false,
        signOut: vi.fn(),
        isSigningOut: false,
      },
      '/protected'
    );

    expect(screen.getByText('Verify DOB Screen')).toBeInTheDocument();
    expect(screen.queryByText('Protected Student Content')).not.toBeInTheDocument();
  });
});
