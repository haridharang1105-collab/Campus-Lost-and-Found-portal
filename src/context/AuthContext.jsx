import { createContext, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { envConfig } from '../utils/env.js';
import { isAllowedCollegeEmail } from '../features/authentication/domainValidation.js';
import { AUTH_ERROR_CODES, classifyAuthError } from '../features/authentication/authErrors.js';
import * as defaultAuthService from '../services/authService.js';

export const AuthContext = createContext(null);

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

  const hydrateSession = useCallback(
    async (nextSession) => {
      const requestId = ++requestCounterRef.current;

      if (!nextSession?.user) {
        setSession(null);
        setUser(null);
        setProfile(null);
        setStatus('unauthenticated');
        return;
      }

      const email = nextSession.user.email || '';
      if (!isAllowedCollegeEmail(email, config.allowedDomains, config.allowSubdomains)) {
        try {
          await authService.signOut();
        } catch {
          // Best-effort sign-out before clearing local state
        }
        if (requestId !== requestCounterRef.current) return;
        setSession(null);
        setUser(null);
        setProfile(null);
        setAuthError(
          classifyAuthError('Only college email accounts are permitted.', config.allowedDomains)
        );
        setStatus('unauthenticated');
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
          setSession(null);
          setUser(null);
          setProfile(null);
          setAuthError({
            code: AUTH_ERROR_CODES.PROFILE_MISSING,
            title: 'Profile verification failed',
            message:
              'Your student profile could not be verified. Please sign in again with your college Google account.',
          });
          setStatus('unauthenticated');
          return;
        }

        setSession(nextSession);
        setUser(nextSession.user);
        setProfile(fetchedProfile);
        setAuthError(null);
        setStatus('authenticated');
      } catch (err) {
        if (requestId !== requestCounterRef.current) return;
        setSession(null);
        setUser(null);
        setProfile(null);
        setAuthError(classifyAuthError(err, config.allowedDomains));
        setStatus('unauthenticated');
      }
    },
    [authService, config.allowSubdomains, config.allowedDomains]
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
        await hydrateSession(initialSession);
      } catch (err) {
        if (!isMounted) return;
        setAuthError(classifyAuthError(err, config.allowedDomains));
        setStatus('unauthenticated');
      }
    }

    initAuth();

    const unsubscribe = authService.onAuthStateChange((event, nextSession) => {
      if (!isMounted) return;
      if (event === 'SIGNED_OUT') {
        requestCounterRef.current += 1;
        setSession(null);
        setUser(null);
        setProfile(null);
        setStatus('unauthenticated');
        return;
      }

      if (
        event === 'SIGNED_IN' ||
        event === 'TOKEN_REFRESHED' ||
        event === 'USER_UPDATED' ||
        event === 'INITIAL_SESSION'
      ) {
        hydrateSession(nextSession);
      }
    });

    return () => {
      isMounted = false;
      unsubscribe();
    };
  }, [authService, config.allowedDomains, config.isSupabaseConfigured, hydrateSession]);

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
      setSession(null);
      setUser(null);
      setProfile(null);
      setAuthError(null);
      setStatus('unauthenticated');
    } catch (err) {
      setAuthError(classifyAuthError(err, config.allowedDomains));
    } finally {
      setIsSigningOut(false);
    }
  }, [authService, config.allowedDomains, config.isSupabaseConfigured]);

  const clearAuthError = useCallback(() => {
    setAuthError(null);
  }, []);

  const reportAuthError = useCallback((errorObj) => {
    setAuthError(errorObj);
    setIsSigningIn(false);
  }, []);

  const value = useMemo(
    () => ({
      status,
      isLoading: status === 'loading',
      isAuthenticated: status === 'authenticated' && Boolean(user) && Boolean(profile),
      isAdmin: status === 'authenticated' && profile?.role === 'admin' && profile?.status === 'active',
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
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
