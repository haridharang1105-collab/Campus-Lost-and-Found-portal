import { beforeEach, describe, expect, it } from 'vitest';
import {
  buildLocationPath,
  clearAuthRedirect,
  consumeAuthRedirect,
  DEFAULT_AUTH_REDIRECT,
  REDIRECT_STORAGE_KEY,
  sanitizeRedirectPath,
  saveAuthRedirect,
} from './redirectStorage.js';

describe('redirectStorage', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  it('allows valid relative in-app paths including query strings and hashes', () => {
    expect(sanitizeRedirectPath('/admin')).toBe('/admin');
    expect(sanitizeRedirectPath('/dashboard?tab=matches#top')).toBe('/dashboard?tab=matches#top');
    expect(buildLocationPath({ pathname: '/admin', search: '?view=logs', hash: '#recent' })).toBe(
      '/admin?view=logs#recent'
    );
  });

  it('rejects external URLs, protocol-relative paths, backslashes, and unsafe schemes', () => {
    expect(sanitizeRedirectPath('https://evil.com/phish')).toBe(DEFAULT_AUTH_REDIRECT);
    expect(sanitizeRedirectPath('http://localhost:9999/steal')).toBe(DEFAULT_AUTH_REDIRECT);
    expect(sanitizeRedirectPath('//evil.com/steal')).toBe(DEFAULT_AUTH_REDIRECT);
    expect(sanitizeRedirectPath('/\\evil.com/steal')).toBe(DEFAULT_AUTH_REDIRECT);
    expect(sanitizeRedirectPath('javascript:alert(1)')).toBe(DEFAULT_AUTH_REDIRECT);
    expect(sanitizeRedirectPath('data:text/html,<script>alert(1)</script>')).toBe(
      DEFAULT_AUTH_REDIRECT
    );
    expect(sanitizeRedirectPath(' /admin')).toBe(DEFAULT_AUTH_REDIRECT);
    expect(sanitizeRedirectPath('')).toBe(DEFAULT_AUTH_REDIRECT);
    expect(sanitizeRedirectPath(null)).toBe(DEFAULT_AUTH_REDIRECT);
  });

  it('prevents auth loop redirects to /login or /auth/callback', () => {
    expect(sanitizeRedirectPath('/login')).toBe(DEFAULT_AUTH_REDIRECT);
    expect(sanitizeRedirectPath('/auth/callback?code=123')).toBe(DEFAULT_AUTH_REDIRECT);
  });

  it('saves, consumes, and clears validated redirect targets in sessionStorage', () => {
    saveAuthRedirect('/admin?tab=users');
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBe('/admin?tab=users');

    const consumed = consumeAuthRedirect();
    expect(consumed).toBe('/admin?tab=users');
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBeNull();
  });

  it('falls back to /dashboard and clears invalid or external stored redirects', () => {
    window.sessionStorage.setItem(REDIRECT_STORAGE_KEY, 'https://attacker.example/steal');
    expect(consumeAuthRedirect()).toBe(DEFAULT_AUTH_REDIRECT);
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBeNull();

    saveAuthRedirect('https://attacker.example/steal');
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBeNull();

    saveAuthRedirect('/admin');
    clearAuthRedirect();
    expect(window.sessionStorage.getItem(REDIRECT_STORAGE_KEY)).toBeNull();
  });
});
