import { describe, expect, it, vi } from 'vitest';
import {
  computeHmacHex,
  extractTrustedClientIp,
  handleVerifyDobRequest,
  importHmacKey,
  isValidDobInput,
  LOCKED_OUT_MESSAGE,
  UNIFORM_DOB_FAILURE_MESSAGE,
} from './dobVerifyCore.js';

const DOB_PEPPER = 'test-dob-pepper-secret-32-chars!!';
const IP_PEPPER = 'test-ip-pepper-secret-32-chars!!!';

function makeRequest(body, headers = {}, method = 'POST') {
  return new Request('https://example.supabase.co/functions/v1/verify-dob', {
    method,
    headers: {
      'Content-Type': 'application/json',
      authorization: 'Bearer valid-jwt',
      'cf-connecting-ip': '203.0.113.10',
      ...headers,
    },
    body: method === 'POST' ? JSON.stringify(body) : undefined,
  });
}

function makeDeps(overrides = {}) {
  return {
    dobPepper: DOB_PEPPER,
    ipPepper: IP_PEPPER,
    getUserFromJwt: vi.fn().mockResolvedValue({
      id: 'u-1',
      email: '24ugcca00112@drngpasc.ac.in',
      email_confirmed_at: '2026-12-01T10:00:00Z',
      app_metadata: { provider: 'google', providers: ['google'] },
    }),
    getProfile: vi.fn().mockResolvedValue({
      id: 'u-1',
      status: 'active',
      dob_verified_at: null,
    }),
    checkAndReserveAttempt: vi.fn().mockResolvedValue({ allowed: true }),
    getRegistryHmac: vi.fn().mockResolvedValue(null),
    recordVerificationSuccess: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
}

describe('verify-dob Edge Function core', () => {
  it('validates strict YYYY-MM-DD dates and rejects invalid calendar dates', () => {
    expect(isValidDobInput('2006-05-14')).toBe(true);
    expect(isValidDobInput('2006-02-30')).toBe(false);
    expect(isValidDobInput('14-05-2006')).toBe(false);
    expect(isValidDobInput('2025-01-01')).toBe(false);
  });

  it('ignores client-supplied x-forwarded-for and trusts cf-connecting-ip or remoteAddr', () => {
    const spoofedHeaders = new Headers({
      'x-forwarded-for': '1.2.3.4, 5.6.7.8',
      'cf-connecting-ip': '198.51.100.42',
    });
    expect(extractTrustedClientIp(spoofedHeaders, '10.0.0.1')).toBe('198.51.100.42');

    const noCfHeaders = new Headers({ 'x-forwarded-for': '1.2.3.4' });
    expect(extractTrustedClientIp(noCfHeaders, '198.51.100.99')).toBe('198.51.100.99');
    expect(extractTrustedClientIp(noCfHeaders, null)).toBe('unknown');
  });

  it('verifies matching dummy DOB via crypto.subtle.verify and records success', async () => {
    const key = await importHmacKey(DOB_PEPPER);
    const storedHex = await computeHmacHex(key, '24ugcca00112@drngpasc.ac.in:2006-05-14');
    const deps = makeDeps({
      getRegistryHmac: vi.fn().mockResolvedValue(storedHex),
    });

    const res = await handleVerifyDobRequest({
      req: makeRequest({ dob: '2006-05-14' }),
      ...deps,
    });
    const json = await res.json();

    expect(res.status).toBe(200);
    expect(json).toEqual({ verified: true });
    expect(deps.recordVerificationSuccess).toHaveBeenCalledWith({
      userId: 'u-1',
      email: '24ugcca00112@drngpasc.ac.in',
    });
  });

  it('returns identical uniform 403 for both wrong DOB and missing registry record', async () => {
    const key = await importHmacKey(DOB_PEPPER);
    const storedHex = await computeHmacHex(key, '24ugcca00112@drngpasc.ac.in:2006-05-14');

    const wrongRes = await handleVerifyDobRequest({
      req: makeRequest({ dob: '2006-05-15' }),
      ...makeDeps({ getRegistryHmac: vi.fn().mockResolvedValue(storedHex) }),
    });
    const missingRes = await handleVerifyDobRequest({
      req: makeRequest({ dob: '2006-05-14' }),
      ...makeDeps({ getRegistryHmac: vi.fn().mockResolvedValue(null) }),
    });

    expect(wrongRes.status).toBe(403);
    expect(missingRes.status).toBe(403);
    expect(await wrongRes.json()).toEqual({ error: UNIFORM_DOB_FAILURE_MESSAGE });
    expect(await missingRes.json()).toEqual({ error: UNIFORM_DOB_FAILURE_MESSAGE });
  });

  it('returns 429 when atomic rate-limit reservation is locked', async () => {
    const deps = makeDeps({
      checkAndReserveAttempt: vi.fn().mockResolvedValue({ allowed: false, reason: 'locked' }),
    });

    const res = await handleVerifyDobRequest({
      req: makeRequest({ dob: '2006-05-14' }),
      ...deps,
    });

    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ error: LOCKED_OUT_MESSAGE });
    expect(deps.getRegistryHmac).not.toHaveBeenCalled();
  });
});
