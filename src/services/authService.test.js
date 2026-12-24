import { describe, expect, it, vi } from 'vitest';
import { signInWithGoogle, signOut, updateMyProfile, verifyDob } from './authService.js';

describe('authService', () => {
  it('initiates Google OAuth with account selector and callback URL', async () => {
    const signInWithOAuth = vi.fn().mockResolvedValue({ data: { provider: 'google' }, error: null });
    const mockClient = { auth: { signInWithOAuth } };

    await signInWithGoogle({
      redirectTo: 'https://campus.example.com/auth/callback',
      client: mockClient,
    });

    expect(signInWithOAuth).toHaveBeenCalledWith({
      provider: 'google',
      options: {
        redirectTo: 'https://campus.example.com/auth/callback',
        queryParams: { prompt: 'select_account' },
      },
    });
  });

  it('signs out via Supabase auth client', async () => {
    const signOutMock = vi.fn().mockResolvedValue({ error: null });
    await signOut({ auth: { signOut: signOutMock } });
    expect(signOutMock).toHaveBeenCalledTimes(1);
  });

  it('blocks attempts to self-assign admin role or mutate protected profile fields', async () => {
    const updateMock = vi.fn();
    const mockClient = { from: vi.fn(() => ({ update: updateMock })) };

    await expect(
      updateMyProfile('user-1', { role: 'admin' }, mockClient)
    ).rejects.toThrow(/Cannot modify protected profile fields: role/i);

    await expect(
      updateMyProfile('user-1', { status: 'active', email: 'hack@drngpasc.ac.in' }, mockClient)
    ).rejects.toThrow(/Cannot modify protected profile fields/i);

    expect(mockClient.from).not.toHaveBeenCalled();
  });

  it('updates only safe student profile fields', async () => {
    const single = vi.fn().mockResolvedValue({
      data: { id: 'user-1', full_name: 'Aarav K', department: 'CSE', graduation_year: 2027 },
      error: null,
    });
    const select = vi.fn(() => ({ single }));
    const eq = vi.fn(() => ({ select }));
    const update = vi.fn(() => ({ eq }));
    const mockClient = { from: vi.fn(() => ({ update })) };

    const result = await updateMyProfile(
      'user-1',
      { full_name: '  Aarav K ', department: 'CSE', graduation_year: 2027 },
      mockClient
    );

    expect(update).toHaveBeenCalledWith({
      full_name: 'Aarav K',
      department: 'CSE',
      graduation_year: 2027,
    });
    expect(result.full_name).toBe('Aarav K');
  });

  it('invokes verify-dob Edge Function and surfaces safe server error', async () => {
    const invokeOk = vi.fn().mockResolvedValue({ data: { verified: true }, error: null });
    const okResult = await verifyDob('2006-05-14', { functions: { invoke: invokeOk } });
    expect(invokeOk).toHaveBeenCalledWith('verify-dob', { body: { dob: '2006-05-14' } });
    expect(okResult).toEqual({ verified: true });

    const invokeErr = vi.fn().mockResolvedValue({
      data: null,
      error: {
        message: 'Edge Function returned a non-2xx status code',
        context: {
          status: 403,
          json: async () => ({ error: 'Date of birth could not be verified.' }),
        },
      },
    });
    await expect(verifyDob('2006-05-15', { functions: { invoke: invokeErr } })).rejects.toThrow(
      /Date of birth could not be verified/i
    );
  });
});
