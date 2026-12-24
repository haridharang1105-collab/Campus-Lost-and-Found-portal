import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { AuthProvider } from '../context/AuthContext.jsx';
import { AppRoutes } from '../App.jsx';
import { REDIRECT_STORAGE_KEY } from '../features/authentication/redirectStorage.js';

const baseConfig = {
  isSupabaseConfigured: true,
  allowedDomains: ['drngpasc.ac.in'],
  allowSubdomains: false,
  campusName: 'DRNGPASC Campus',
};

function createMockAuthService(overrides = {}) {
  return {
    getSession: vi.fn().mockResolvedValue(null),
    onAuthStateChange: vi.fn(() => () => {}),
    getMyProfile: vi.fn().mockResolvedValue(null),
    signInWithGoogle: vi.fn().mockResolvedValue({}),
    signOut: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
}

describe('OAuth redirect preservation across LoginPage and AuthCallbackPage', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  it('saves a protected /admin destination before OAuth and restores it for a verified admin', async () => {
    const unauthService = createMockAuthService();

    const { unmount } = render(
      <MemoryRouter initialEntries={['/admin']}>
        <AuthProvider authService={unauthService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    const googleButton = await screen.findByRole('button', { name: /Continue with Google/i });
    fireEvent.click(googleButton);

    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBe('/admin');
    expect(unauthService.signInWithGoogle).toHaveBeenCalledTimes(1);
    unmount();

    const adminService = createMockAuthService({
      getSession: vi.fn().mockResolvedValue({
        access_token: 'tok-admin',
        user: {
          id: 'u-admin',
          email: 'admin@drngpasc.ac.in',
          email_confirmed_at: '2026-12-01T10:00:00Z',
          app_metadata: { provider: 'google', providers: ['google'] },
        },
      }),
      getMyProfile: vi.fn().mockResolvedValue({
        id: 'u-admin',
        email: 'admin@drngpasc.ac.in',
        full_name: 'Campus Admin',
        role: 'admin',
        status: 'active',
        dob_verified_at: '2026-12-01T10:05:00Z',
        created_at: '2026-12-01T10:00:00Z',
      }),
    });

    render(
      <MemoryRouter initialEntries={['/auth/callback?code=pkce-code']}>
        <AuthProvider authService={adminService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Admin Console \(Phase 2 Guard\)/i)).toBeInTheDocument();
    });
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBeNull();
  });

  it('blocks a regular student redirected back to /admin after OAuth callback', async () => {
    window.sessionStorage.setItem(REDIRECT_STORAGE_KEY, '/admin');

    const studentService = createMockAuthService({
      getSession: vi.fn().mockResolvedValue({
        access_token: 'tok-stu',
        user: {
          id: 'u-stu',
          email: '24ugcca00112@drngpasc.ac.in',
          email_confirmed_at: '2026-12-01T10:00:00Z',
          app_metadata: { provider: 'google', providers: ['google'] },
        },
      }),
      getMyProfile: vi.fn().mockResolvedValue({
        id: 'u-stu',
        email: '24ugcca00112@drngpasc.ac.in',
        full_name: 'Student User',
        role: 'student',
        status: 'active',
        dob_verified_at: '2026-12-01T10:05:00Z',
        created_at: '2026-12-01T10:00:00Z',
      }),
    });

    render(
      <MemoryRouter initialEntries={['/auth/callback?code=pkce-code']}>
        <AuthProvider authService={studentService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Admin Access Required/i)).toBeInTheDocument();
    });
    expect(screen.queryByText(/Admin Console \(Phase 2 Guard\)/i)).not.toBeInTheDocument();
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBeNull();
  });

  it('falls back to /dashboard when sessionStorage holds an external redirect URL', async () => {
    window.sessionStorage.setItem(REDIRECT_STORAGE_KEY, 'https://evil.example/steal');

    const studentService = createMockAuthService({
      getSession: vi.fn().mockResolvedValue({
        access_token: 'tok-stu',
        user: {
          id: 'u-stu',
          email: '24ugcca00112@drngpasc.ac.in',
          email_confirmed_at: '2026-12-01T10:00:00Z',
          app_metadata: { provider: 'google', providers: ['google'] },
        },
      }),
      getMyProfile: vi.fn().mockResolvedValue({
        id: 'u-stu',
        email: '24ugcca00112@drngpasc.ac.in',
        full_name: 'Student User',
        role: 'student',
        status: 'active',
        dob_verified_at: '2026-12-01T10:05:00Z',
        created_at: '2026-12-01T10:00:00Z',
      }),
    });

    render(
      <MemoryRouter initialEntries={['/auth/callback?code=pkce-code']}>
        <AuthProvider authService={studentService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Welcome, Student User/i)).toBeInTheDocument();
    });
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBeNull();
  });

  it('clears saved redirect when OAuth callback returns an error', async () => {
    window.sessionStorage.setItem(REDIRECT_STORAGE_KEY, '/admin');
    const mockService = createMockAuthService();

    render(
      <MemoryRouter initialEntries={['/auth/callback?error=access_denied&error_description=Cancelled']}>
        <AuthProvider authService={mockService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Sign-in cancelled/i)).toBeInTheDocument();
    });
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBeNull();
  });
});
