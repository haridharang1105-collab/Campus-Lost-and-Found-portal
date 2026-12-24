import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { AuthContext } from '../context/AuthContext.jsx';
import VerifyDobPage from './VerifyDobPage.jsx';

function renderVerifyDob({ authOverrides = {}, verifyDobFn = vi.fn() } = {}) {
  const authValue = {
    user: { id: 'u-1', email: '24ugcca00112@drngpasc.ac.in' },
    profile: { id: 'u-1', email: '24ugcca00112@drngpasc.ac.in', dob_verified_at: null },
    isDobVerified: false,
    refreshProfile: vi.fn().mockResolvedValue({ dob_verified_at: '2026-12-24T00:00:00Z' }),
    signOut: vi.fn().mockResolvedValue(undefined),
    isSigningOut: false,
    ...authOverrides,
  };

  return {
    authValue,
    ...render(
      <AuthContext.Provider value={authValue}>
        <MemoryRouter initialEntries={['/verify-dob']}>
          <Routes>
            <Route path="/verify-dob" element={<VerifyDobPage verifyDobFn={verifyDobFn} />} />
            <Route path="/dashboard" element={<div>Student Dashboard</div>} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    ),
  };
}

describe('VerifyDobPage', () => {
  it('verifies valid DOB, refreshes profile, and navigates to dashboard', async () => {
    const verifyDobFn = vi.fn().mockResolvedValue({ verified: true });
    const { authValue } = renderVerifyDob({ verifyDobFn });

    const input = screen.getByLabelText(/Date of Birth/i);
    fireEvent.change(input, { target: { value: '2006-05-14' } });
    fireEvent.click(screen.getByRole('button', { name: /Verify & Continue/i }));

    await waitFor(() => {
      expect(verifyDobFn).toHaveBeenCalledWith('2006-05-14');
      expect(authValue.refreshProfile).toHaveBeenCalledTimes(1);
      expect(screen.getByText('Student Dashboard')).toBeInTheDocument();
    });
  });

  it('displays safe error message when verification fails or account is locked', async () => {
    const verifyDobFn = vi
      .fn()
      .mockRejectedValue(
        new Error('Date of birth could not be verified. Please check your entry or contact campus student affairs.')
      );
    renderVerifyDob({ verifyDobFn });

    fireEvent.change(screen.getByLabelText(/Date of Birth/i), {
      target: { value: '2006-05-15' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Verify & Continue/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      /Date of birth could not be verified/i
    );
  });
});
