import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';

vi.mock('./utils/env.js', () => ({
  envConfig: {
    supabaseUrl: 'https://example-campus.supabase.co',
    supabasePublishableKey: 'sb_publishable_test_placeholder',
    allowedDomains: ['drngpasc.ac.in'],
    allowSubdomains: false,
    campusName: 'DRNGPASC Campus',
    isSupabaseConfigured: true,
  },
}));

vi.mock('./services/authService.js', () => ({
  getSession: vi.fn().mockResolvedValue(null),
  onAuthStateChange: vi.fn(() => () => {}),
  getMyProfile: vi.fn().mockResolvedValue(null),
  signInWithGoogle: vi.fn().mockResolvedValue({}),
  signOut: vi.fn().mockResolvedValue(undefined),
}));

import App from './App.jsx';

describe('App Phase 2 routing shell', () => {
  it('redirects unauthenticated visitors to the college sign-in page', async () => {
    render(<App />);

    expect(
      await screen.findByRole('button', { name: /Continue with Google/i })
    ).toBeInTheDocument();
    expect(screen.getByText(/Campus Lost & Found Portal/i)).toBeInTheDocument();
    expect(screen.getByText(/@drngpasc\.ac\.in/i)).toBeInTheDocument();
  });
});
