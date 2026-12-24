import { createContext, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { envConfig } from '../utils/env.js';
import { isAllowedCollegeEmail } from '../features/authentication/domainValidation.js';
import { AUTH_ERROR_CODES, classifyAuthError } from '../features/authentication/authErrors.js';
import * as defaultAuthService from '../services/authService.js';

export const AuthContext = createContext(null);

/**
 * Defense-in-depth check against server-controlled Supabase `app_metadata`.
 * Never inspects `user_metadata` for authorization decisions.
 */
export function hasValidGoogleProvider(user) {
  const appMeta = user?.app_metadata;
  if (!appMeta || typeof appMeta !== 'object') {
    return true;
  }

  const hasProvider = Object.prototype.hasOwnProperty.call(appMeta, 'provider');
  const hasProviders = Array.isArray(appMeta.providers);
  if (!hasProvider && !hasProviders) {
    return true;
  }

  if (hasProvider && String(appMeta.provider || '').toLowerCase() !== 'google') {
    return false;
  }

  if (hasProviders && !appMeta.providers.some((p) => String(p).toLowerCase() === 'google')) {
    return false;
  }

  return true;
}

function getSessionFingerprint(nextSession) {
  if (!nextSession?.user?.id) return null;
  return `${nextSession.user.id}:${nextSession.access_token || 'session'}`;
}

export function AuthProvider({
  children,
  authService = defaultAuthService,
  config = envConfig,
}) {
  const [status, setStatus] = useState(config.isSupabaseConfigured ? 'loading' : 'unauthenticated');
  const [session, setSession] = useState(null);
  const [user, setUser] = useState(null);
  const [profile, setProfile] = useState(null);
  const [authError, setAuthError] = useState(null);
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [isSigningOut, setIsSigningOut] = useState(false);

  const requestCounterRef = useRef(0);
  const inFlightKeyRef = useRef(null);
  const hydratedKeyRef = useRef(null);

  const resetAuthState = useCallback((nextError = null, { preserveError = false } = {}) => {
    inFlightKeyRef.current = null;
    hydratedKeyRef.current = null;
    setSession(null);
    setUser(null);
    setProfile(null);
    if (!preserveError) {
      setAuthError(nextError);
    }
    setStatus('unauthenticated');
  }, []);

  const hydrateSession = useCallback(
    async (nextSession, { source = 'manual' } = {}) => {
      if (!nextSession?.user) {
        requestCounterRef.current += 1;
        // Preserve any OAuth callback error reported before initial getSession() settled
        resetAuthState(null, { preserveError: true });
        return;
      }

      const sessionKey = getSessionFingerprint(nextSession);

      // Deduplicate overlapping or repeated hydration for the same session token
      if (
        sessionKey &&
        (inFlightKeyRef.current === sessionKey ||
          ((source === 'INITIAL_SESSION' || source === 'INIT' || source === 'SIGNED_IN') &&
            hydratedKeyRef.current === sessionKey))
      ) {
        return;
      }

      const requestId = ++requestCounterRef.current;
      inFlightKeyRef.current = sessionKey;

      const email = nextSession.user.email || '';
      if (!isAllowedCollegeEmail(email, config.allowedDomains, config.allowSubdomains)) {
        try {
          await authService.signOut();
        } catch {
          // Best-effort sign-out before clearing local state
        }
        if (requestId !== requestCounterRef.current) return;
        resetAuthState(
          classifyAuthError('Only college email accounts are permitted.', config.allowedDomains)
        );
        return;
      }

      const hasExplicitUnconfirmedEmail =
        Object.prototype.hasOwnProperty.call(nextSession.user, 'email_confirmed_at') &&
        !nextSession.user.email_confirmed_at;

      if (!hasValidGoogleProvider(nextSession.user) || hasExplicitUnconfirmedEmail) {
        try {
          await authService.signOut();
        } catch {
          // Best-effort sign-out before clearing local state
        }
        if (requestId !== requestCounterRef.current) return;
        resetAuthState({
          code: AUTH_ERROR_CODES.AUTH_ERROR,
          title: 'Verified Google login required',
          message:
            'Only confirmed college Google accounts are permitted to access this portal. Please sign in again with Google.',
        });
        return;
      }

      try {
        const fetchedProfile = await authService.getMyProfile(nextSession.user.id);
        if (requestId !== requestCounterRef.current) return;

        if (!fetchedProfile) {
          try {
            await authService.signOut();
          } catch {
            // Best-effort cleanup
          }
          if (requestId !== requestCounterRef.current) return;
          resetAuthState({
            code: AUTH_ERROR_CODES.PROFILE_MISSING,
            title: 'Profile verification failed',
            message:
              'Your student profile could not be verified or access was revoked. Please sign in again with your college Google account.',
          });
          return;
        }

        inFlightKeyRef.current = null;
        hydratedKeyRef.current = sessionKey;
        setSession(nextSession);
        setUser(nextSession.user);
        setProfile(fetchedProfile);
        setAuthError(null);
        setStatus('authenticated');
      } catch (err) {
        if (requestId !== requestCounterRef.current) return;
        resetAuthState(classifyAuthError(err, config.allowedDomains));
      }
    },
    [authService, config.allowSubdomains, config.allowedDomains, resetAuthState]
  );

  useEffect(() => {
    if (!config.isSupabaseConfigured) {
      setStatus('unauthenticated');
      return undefined;
    }

    let isMounted = true;

    async function initAuth() {
      try {
        const initialSession = await authService.getSession();
        if (!isMounted) return;
        await hydrateSession(initialSession, { source: 'INIT' });
      } catch (err) {
        if (!isMounted) return;
        resetAuthState(classifyAuthError(err, config.allowedDomains));
      }
    }

    initAuth();

    const unsubscribe = authService.onAuthStateChange((event, nextSession) => {
      if (!isMounted) return;
      if (event === 'SIGNED_OUT') {
        requestCounterRef.current += 1;
        resetAuthState(null);
        return;
      }

      if (
        event === 'SIGNED_IN' ||
        event === 'TOKEN_REFRESHED' ||
        event === 'USER_UPDATED' ||
        event === 'INITIAL_SESSION'
      ) {
        hydrateSession(nextSession, { source: event });
      }
    });

    return () => {
      isMounted = false;
      unsubscribe();
    };
  }, [authService, config.allowedDomains, config.isSupabaseConfigured, hydrateSession, resetAuthState]);

  const signInWithGoogle = useCallback(async () => {
    if (!config.isSupabaseConfigured) {
      setAuthError(classifyAuthError('Supabase not configured', config.allowedDomains));
      return;
    }

    setAuthError(null);
    setIsSigningIn(true);
    try {
      await authService.signInWithGoogle();
    } catch (err) {
      setAuthError(classifyAuthError(err, config.allowedDomains));
      setIsSigningIn(false);
    }
  }, [authService, config.allowedDomains, config.isSupabaseConfigured]);

  const signOut = useCallback(async () => {
    setIsSigningOut(true);
    try {
      if (config.isSupabaseConfigured) {
        await authService.signOut();
      }
      requestCounterRef.current += 1;
      resetAuthState(null);
    } catch (err) {
      setAuthError(classifyAuthError(err, config.allowedDomains));
    } finally {
      setIsSigningOut(false);
    }
  }, [authService, config.allowedDomains, config.isSupabaseConfigured, resetAuthState]);

  const clearAuthError = useCallback(() => {
    setAuthError(null);
  }, []);

  const reportAuthError = useCallback((errorObj) => {
    setAuthError(errorObj);
    setIsSigningIn(false);
  }, []);

  const refreshProfile = useCallback(async () => {
    if (!config.isSupabaseConfigured || !user?.id) {
      return null;
    }
    const updatedProfile = await authService.getMyProfile(user.id);
    if (!updatedProfile) {
      return null;
    }
    setProfile(updatedProfile);
    return updatedProfile;
  }, [authService, config.isSupabaseConfigured, user]);

  const value = useMemo(
    () => ({
      status,
      isLoading: status === 'loading',
      isAuthenticated: status === 'authenticated' && Boolean(user) && Boolean(profile),
      isDobVerified: status === 'authenticated' && Boolean(profile?.dob_verified_at),
      isAdmin:
        status === 'authenticated' &&
        profile?.role === 'admin' &&
        profile?.status === 'active' &&
        Boolean(profile?.dob_verified_at),
      isSuspended: status === 'authenticated' && profile?.status === 'suspended',
      isSupabaseConfigured: config.isSupabaseConfigured,
      session,
      user,
      profile,
      authError,
      isSigningIn,
      isSigningOut,
      signInWithGoogle,
      signOut,
      clearAuthError,
      reportAuthError,
      refreshProfile,
    }),
    [
      status,
      config.isSupabaseConfigured,
      session,
      user,
      profile,
      authError,
      isSigningIn,
      isSigningOut,
      signInWithGoogle,
      signOut,
      clearAuthError,
      reportAuthError,
      refreshProfile,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
