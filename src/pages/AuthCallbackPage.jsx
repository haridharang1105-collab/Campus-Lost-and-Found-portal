import { useEffect, useRef } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { useAuth } from '../hooks/useAuth.js';
import { envConfig } from '../utils/env.js';
import { classifyAuthError, parseOAuthCallbackParams } from '../features/authentication/authErrors.js';
import { AuthLoadingScreen } from '../features/authentication/ProtectedRoute.jsx';

export default function AuthCallbackPage() {
  const { status, isAuthenticated, authError, reportAuthError } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const handledErrorRef = useRef(false);

  useEffect(() => {
    const parsed = parseOAuthCallbackParams(location.search, location.hash);
    if (parsed.hasError && !handledErrorRef.current) {
      handledErrorRef.current = true;
      reportAuthError(classifyAuthError(parsed, envConfig.allowedDomains));
      navigate('/login', { replace: true });
      return;
    }

    if (status === 'loading') {
      return;
    }

    if (isAuthenticated) {
      navigate('/dashboard', { replace: true });
      return;
    }

    if (status === 'unauthenticated') {
      if (!authError && !handledErrorRef.current) {
        handledErrorRef.current = true;
        reportAuthError(
          classifyAuthError('Authentication session could not be established.', envConfig.allowedDomains)
        );
      }
      navigate('/login', { replace: true });
    }
  }, [authError, isAuthenticated, location.hash, location.search, navigate, reportAuthError, status]);

  return <AuthLoadingScreen message="Completing secure Google sign-in..." />;
}
