/**
 * Maps OAuth callback parameters and Supabase auth errors into safe,
 * user-facing messages without exposing backend internals.
 */

export const AUTH_ERROR_CODES = {
  UNAUTHORIZED_DOMAIN: 'UNAUTHORIZED_DOMAIN',
  OAUTH_CANCELLED: 'OAUTH_CANCELLED',
  SUPABASE_NOT_CONFIGURED: 'SUPABASE_NOT_CONFIGURED',
  PROFILE_MISSING: 'PROFILE_MISSING',
  ACCOUNT_SUSPENDED: 'ACCOUNT_SUSPENDED',
  AUTH_ERROR: 'AUTH_ERROR',
};

export function parseOAuthCallbackParams(search = '', hash = '') {
  const searchParams = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search);
  const hashParams = new URLSearchParams(hash.startsWith('#') ? hash.slice(1) : hash);

  const error = searchParams.get('error') || hashParams.get('error') || '';
  const errorCode = searchParams.get('error_code') || hashParams.get('error_code') || '';
  const errorDescription =
    searchParams.get('error_description') || hashParams.get('error_description') || '';
  const code = searchParams.get('code') || '';

  return {
    code,
    error,
    errorCode,
    errorDescription: errorDescription.replace(/\+/g, ' '),
    hasError: Boolean(error || errorCode || errorDescription),
  };
}

export function classifyAuthError(rawInput, allowedDomains = ['drngpasc.ac.in']) {
  const domainLabel =
    Array.isArray(allowedDomains) && allowedDomains.length > 0
      ? allowedDomains.map((d) => `@${d}`).join(' or ')
      : '@drngpasc.ac.in';

  const rawText =
    typeof rawInput === 'string'
      ? rawInput
      : [rawInput?.error, rawInput?.errorCode, rawInput?.errorDescription, rawInput?.message]
          .filter(Boolean)
          .join(' ');

  const normalized = rawText.toLowerCase();

  if (
    normalized.includes('access_denied') ||
    normalized.includes('cancel') ||
    normalized.includes('popup_closed')
  ) {
    return {
      code: AUTH_ERROR_CODES.OAUTH_CANCELLED,
      title: 'Sign-in cancelled',
      message: 'Google sign-in was cancelled before completion. You can try again whenever you are ready.',
    };
  }

  if (
    normalized.includes('drngpasc.ac.in') ||
    normalized.includes('college email') ||
    normalized.includes('domain') ||
    normalized.includes('42501') ||
    normalized.includes('before_user_created')
  ) {
    return {
      code: AUTH_ERROR_CODES.UNAUTHORIZED_DOMAIN,
      title: 'College email required',
      message: `Only verified ${domainLabel} college Google accounts are permitted to access this portal. Personal Gmail or external accounts cannot sign in.`,
    };
  }

  if (normalized.includes('not configured')) {
    return {
      code: AUTH_ERROR_CODES.SUPABASE_NOT_CONFIGURED,
      title: 'Authentication not configured',
      message: 'Supabase environment variables are not configured yet. Please complete .env setup first.',
    };
  }

  if (normalized.includes('suspended')) {
    return {
      code: AUTH_ERROR_CODES.ACCOUNT_SUSPENDED,
      title: 'Account suspended',
      message: 'Your campus portal account has been suspended. Please contact a campus administrator.',
    };
  }

  return {
    code: AUTH_ERROR_CODES.AUTH_ERROR,
    title: 'Authentication failed',
    message: 'We could not complete your sign-in request. Please try again with your college Google account.',
  };
}
