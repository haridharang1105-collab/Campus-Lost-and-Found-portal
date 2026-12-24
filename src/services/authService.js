import { requireSupabase, supabase } from './supabaseClient.js';

const SAFE_PROFILE_COLUMNS =
  'id, email, full_name, avatar_url, role, status, department, graduation_year, dob_verified_at, created_at, updated_at';

/**
 * Initiates Google OAuth PKCE flow via Supabase Auth.
 * Uses prompt=select_account so students with multiple Google logins can choose their college account.
 */
export async function signInWithGoogle({ redirectTo, client = supabase } = {}) {
  const activeClient = client || requireSupabase();
  const callbackUrl =
    redirectTo ||
    (typeof window !== 'undefined' ? `${window.location.origin}/auth/callback` : undefined);

  const { data, error } = await activeClient.auth.signInWithOAuth({
    provider: 'google',
    options: {
      redirectTo: callbackUrl,
      queryParams: {
        prompt: 'select_account',
      },
    },
  });

  if (error) {
    throw error;
  }

  return data;
}

export async function signOut(client = supabase) {
  const activeClient = client || requireSupabase();
  const { error } = await activeClient.auth.signOut();
  if (error) {
    throw error;
  }
}

export async function getSession(client = supabase) {
  const activeClient = client || requireSupabase();
  const { data, error } = await activeClient.auth.getSession();
  if (error) {
    throw error;
  }
  return data.session;
}

export function onAuthStateChange(callback, client = supabase) {
  const activeClient = client || requireSupabase();
  const { data } = activeClient.auth.onAuthStateChange(callback);
  return () => {
    data?.subscription?.unsubscribe();
  };
}

export async function getMyProfile(userId, client = supabase) {
  if (!userId) return null;
  const activeClient = client || requireSupabase();
  const { data, error } = await activeClient
    .from('profiles')
    .select(SAFE_PROFILE_COLUMNS)
    .eq('id', userId)
    .maybeSingle();

  if (error) {
    throw error;
  }

  return data;
}

/**
 * Updates only user-editable profile fields.
 * Privileged fields (role, status, email, id, dob_verified_at) are stripped here AND blocked by PostgreSQL triggers.
 */
export async function updateMyProfile(userId, updates, client = supabase) {
  if (!userId) {
    throw new Error('User ID is required to update profile.');
  }

  const forbiddenKeys = ['role', 'status', 'email', 'id', 'created_at', 'dob_verified_at'];
  const attemptedForbidden = forbiddenKeys.filter((key) =>
    Object.prototype.hasOwnProperty.call(updates || {}, key)
  );
  if (attemptedForbidden.length > 0) {
    throw new Error(`Cannot modify protected profile fields: ${attemptedForbidden.join(', ')}`);
  }

  const safePayload = {};
  if (typeof updates?.full_name === 'string' && updates.full_name.trim()) {
    safePayload.full_name = updates.full_name.trim().slice(0, 120);
  }
  if (updates?.department !== undefined) {
    safePayload.department =
      typeof updates.department === 'string' && updates.department.trim()
        ? updates.department.trim().slice(0, 100)
        : null;
  }
  if (updates?.graduation_year !== undefined) {
    safePayload.graduation_year =
      updates.graduation_year === null || updates.graduation_year === ''
        ? null
        : Number(updates.graduation_year);
  }

  const activeClient = client || requireSupabase();
  const { data, error } = await activeClient
    .from('profiles')
    .update(safePayload)
    .eq('id', userId)
    .select(SAFE_PROFILE_COLUMNS)
    .single();

  if (error) {
    throw error;
  }

  return data;
}

/**
 * Verifies the authenticated student's Date of Birth via the server-side Edge Function.
 */
export async function verifyDob(dob, client = supabase) {
  const activeClient = client || requireSupabase();
  const { data, error } = await activeClient.functions.invoke('verify-dob', {
    body: { dob },
  });

  if (error) {
    let message = error.message || 'Date of birth verification failed.';
    let status = error.context?.status;
    if (error.context && typeof error.context.json === 'function') {
      try {
        const payload = await error.context.json();
        if (payload?.error) {
          message = payload.error;
        }
      } catch {
        // Keep fallback message when error body is not JSON
      }
    }
    const err = new Error(message);
    err.status = status;
    throw err;
  }

  return data;
}
