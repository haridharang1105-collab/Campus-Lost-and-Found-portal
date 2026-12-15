import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { AuthProvider } from './AuthContext.jsx';
import { AppRoutes } from '../App.jsx';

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

describe('AuthContext authentication flows', () => {
  it('restores an existing college student session and renders the dashboard', async () => {
    const studentSession = {
      user: { id: 'u-1', email: '24ugcca00112@drngpasc.ac.in' },
    };
    const studentProfile = {
      id: 'u-1',
      email: '24ugcca00112@drngpasc.ac.in',
      full_name: 'Priya Dharshini',
      role: 'student',
      status: 'active',
      created_at: '2026-12-01T10:00:00Z',
    };

    const mockAuthService = createMockAuthService({
      getSession: vi.fn().mockResolvedValue(studentSession),
      getMyProfile: vi.fn().mockResolvedValue(studentProfile),
    });

    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <AuthProvider authService={mockAuthService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Welcome, Priya Dharshini/i)).toBeInTheDocument();
    });
    expect(screen.getByText('24ugcca00112@drngpasc.ac.in')).toBeInTheDocument();
    expect(screen.getByText(/College domain verified/i)).toBeInTheDocument();
  });

  it('rejects non-college sessions, signs out, and shows domain error on login page', async () => {
    const gmailSession = {
      user: { id: 'u-bad', email: 'personal@gmail.com' },
    };
    const mockAuthService = createMockAuthService({
      getSession: vi.fn().mockResolvedValue(gmailSession),
    });

    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <AuthProvider authService={mockAuthService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(mockAuthService.signOut).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => {
      expect(screen.getByText(/College email required/i)).toBeInTheDocument();
    });
    expect(screen.queryByText(/Student Dashboard Placeholder/i)).not.toBeInTheDocument();
  });

  it('signs out cleanly from the authenticated dashboard', async () => {
    const studentSession = {
      user: { id: 'u-1', email: '24ugcca00112@drngpasc.ac.in' },
    };
    const studentProfile = {
      id: 'u-1',
      email: '24ugcca00112@drngpasc.ac.in',
      full_name: 'Karthik R',
      role: 'student',
      status: 'active',
      created_at: '2026-12-01T10:00:00Z',
    };

    const mockAuthService = createMockAuthService({
      getSession: vi.fn().mockResolvedValue(studentSession),
      getMyProfile: vi.fn().mockResolvedValue(studentProfile),
    });

    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <AuthProvider authService={mockAuthService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Welcome, Karthik R/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Sign out/i }));

    await waitFor(() => {
      expect(mockAuthService.signOut).toHaveBeenCalledTimes(1);
      expect(screen.getByRole('button', { name: /Continue with Google/i })).toBeInTheDocument();
    });
  });

  it('triggers Google OAuth sign-in from the login page', async () => {
    const mockAuthService = createMockAuthService();

    render(
      <MemoryRouter initialEntries={['/login']}>
        <AuthProvider authService={mockAuthService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    const googleButton = await screen.findByRole('button', { name: /Continue with Google/i });
    fireEvent.click(googleButton);

    expect(mockAuthService.signInWithGoogle).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/Redirecting to Google/i)).toBeInTheDocument();
  });

  it('handles OAuth cancellation callback and displays cancellation notice', async () => {
    const mockAuthService = createMockAuthService();

    render(
      <MemoryRouter initialEntries={['/auth/callback?error=access_denied&error_description=User+denied']}>
        <AuthProvider authService={mockAuthService} config={baseConfig}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Sign-in cancelled/i)).toBeInTheDocument();
    });
  });
});
