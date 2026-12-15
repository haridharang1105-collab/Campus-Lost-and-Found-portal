import { describe, expect, it } from 'vitest';
import {
  AUTH_ERROR_CODES,
  classifyAuthError,
  parseOAuthCallbackParams,
} from './authErrors.js';

describe('authErrors', () => {
  it('parses OAuth error parameters from search and hash strings', () => {
    const fromSearch = parseOAuthCallbackParams(
      '?error=access_denied&error_description=The+user+cancelled+the+request'
    );
    expect(fromSearch.hasError).toBe(true);
    expect(fromSearch.error).toBe('access_denied');
    expect(fromSearch.errorDescription).toBe('The user cancelled the request');

    const fromHash = parseOAuthCallbackParams('', '#error=server_error&error_code=403');
    expect(fromHash.hasError).toBe(true);
    expect(fromHash.errorCode).toBe('403');
  });

  it('classifies OAuth cancellation and college domain rejection safely', () => {
    const cancelled = classifyAuthError({ error: 'access_denied', errorDescription: 'User denied' });
    expect(cancelled.code).toBe(AUTH_ERROR_CODES.OAUTH_CANCELLED);

    const rejected = classifyAuthError({
      errorDescription: 'Only verified @drngpasc.ac.in college email accounts are allowed.',
    });
    expect(rejected.code).toBe(AUTH_ERROR_CODES.UNAUTHORIZED_DOMAIN);
    expect(rejected.message).toContain('@drngpasc.ac.in');
  });

  it('returns a safe generic message without leaking internal database details', () => {
    const generic = classifyAuthError({ message: 'pq: internal connection string host=10.0.0.5' });
    expect(generic.code).toBe(AUTH_ERROR_CODES.AUTH_ERROR);
    expect(generic.message).not.toContain('10.0.0.5');
  });
});
