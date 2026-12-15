/**
 * Client-side email normalization and college domain validation helpers.
 * Note: Authoritative security enforcement runs in PostgreSQL (Auth Hook + RLS).
 * These helpers enforce fail-closed UX and defense-in-depth session validation.
 */

export const DEFAULT_ALLOWED_DOMAINS = ['drngpasc.ac.in'];

export function normalizeEmail(email) {
  if (typeof email !== 'string') return '';
  return email.trim().toLowerCase();
}

export function extractEmailDomain(email) {
  const normalized = normalizeEmail(email);
  if (!normalized || /\s/.test(normalized)) {
    return null;
  }

  const parts = normalized.split('@');
  if (parts.length !== 2) {
    return null;
  }

  const [localPart, domainPart] = parts;
  if (!localPart || !domainPart) {
    return null;
  }

  if (!domainPart.includes('.') || domainPart.startsWith('.') || domainPart.endsWith('.')) {
    return null;
  }

  return domainPart;
}

export function isAllowedCollegeEmail(
  email,
  allowedDomains = DEFAULT_ALLOWED_DOMAINS,
  allowSubdomains = false
) {
  const domain = extractEmailDomain(email);
  if (!domain || !Array.isArray(allowedDomains) || allowedDomains.length === 0) {
    return false;
  }

  const normalizedAllowed = allowedDomains
    .map((entry) => (typeof entry === 'string' ? entry.trim().toLowerCase() : ''))
    .filter(Boolean);

  return normalizedAllowed.some((allowedDomain) => {
    if (domain === allowedDomain) {
      return true;
    }
    if (allowSubdomains && domain.endsWith(`.${allowedDomain}`)) {
      return true;
    }
    return false;
  });
}
