/**
 * Validates and persists relative in-app redirect targets across the full-page
 * Google OAuth redirect using sessionStorage.
 */

export const REDIRECT_STORAGE_KEY = 'clfp_post_auth_redirect';
export const DEFAULT_AUTH_REDIRECT = '/dashboard';

const DISALLOWED_REDIRECT_PATHS = new Set(['/login', '/auth/callback']);

export function sanitizeRedirectPath(rawTarget, fallback = DEFAULT_AUTH_REDIRECT) {
  if (typeof rawTarget !== 'string') {
    return fallback;
  }

  // Reject whitespace padding, control characters, or backslashes that browsers may treat as slashes
  if (
    rawTarget.length === 0 ||
    rawTarget.trim() !== rawTarget ||
    /[\x00-\x1f\x7f\\]/.test(rawTarget)
  ) {
    return fallback;
  }

  // Must be a single-slash relative path (reject protocol-relative '//' and external schemes)
  if (!rawTarget.startsWith('/') || rawTarget.startsWith('//')) {
    return fallback;
  }

  try {
    const parsed = new URL(rawTarget, 'https://app.local');
    if (parsed.origin !== 'https://app.local') {
      return fallback;
    }

    if (DISALLOWED_REDIRECT_PATHS.has(parsed.pathname)) {
      return fallback;
    }

    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return fallback;
  }
}

export function buildLocationPath(locationLike) {
  if (!locationLike || typeof locationLike !== 'object') {
    return null;
  }
  const pathname = typeof locationLike.pathname === 'string' ? locationLike.pathname : '';
  if (!pathname) return null;
  const search = typeof locationLike.search === 'string' ? locationLike.search : '';
  const hash = typeof locationLike.hash === 'string' ? locationLike.hash : '';
  return `${pathname}${search}${hash}`;
}

function getStorage(storageOverride) {
  if (storageOverride !== undefined) return storageOverride;
  if (typeof window === 'undefined') return null;
  return window.sessionStorage;
}

export function saveAuthRedirect(rawTarget, storageOverride) {
  const safePath = sanitizeRedirectPath(rawTarget, '');
  const storage = getStorage(storageOverride);
  if (!storage) return;

  try {
    if (!safePath || safePath === DEFAULT_AUTH_REDIRECT) {
      storage.removeItem(REDIRECT_STORAGE_KEY);
      return;
    }
    storage.setItem(REDIRECT_STORAGE_KEY, safePath);
  } catch {
    // Ignore storage quota / private-mode restrictions safely
  }
}

export function clearAuthRedirect(storageOverride) {
  const storage = getStorage(storageOverride);
  if (!storage) return;

  try {
    storage.removeItem(REDIRECT_STORAGE_KEY);
  } catch {
    // Ignore storage access restrictions
  }
}

export function consumeAuthRedirect(storageOverride, fallback = DEFAULT_AUTH_REDIRECT) {
  const storage = getStorage(storageOverride);
  if (!storage) return fallback;

  let raw = null;
  try {
    raw = storage.getItem(REDIRECT_STORAGE_KEY);
    storage.removeItem(REDIRECT_STORAGE_KEY);
  } catch {
    return fallback;
  }

  return sanitizeRedirectPath(raw, fallback);
}
