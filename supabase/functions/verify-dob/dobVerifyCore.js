const encoder = new TextEncoder();

export const UNIFORM_DOB_FAILURE_MESSAGE =
  'Date of birth could not be verified. Please check your entry or contact campus student affairs.';

export const LOCKED_OUT_MESSAGE =
  'Too many failed attempts. Please try again later or contact campus student affairs.';

const DUMMY_HEX_DIGEST = '0'.repeat(64);

/**
 * Validates strict YYYY-MM-DD format, calendar round-trip, and reasonable student birth year.
 */
export function isValidDobInput(dob, now = new Date()) {
  if (typeof dob !== 'string') return false;
  const trimmed = dob.trim();
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
  if (!match) return false;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const maxYear = now.getUTCFullYear() - 15;

  if (year < 1970 || year > maxYear || month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }

  const parsed = new Date(Date.UTC(year, month - 1, day));
  return (
    parsed.getUTCFullYear() === year &&
    parsed.getUTCMonth() === month - 1 &&
    parsed.getUTCDate() === day
  );
}

/**
 * Extracts a trustworthy client IP from platform-injected headers or connection info.
 * Never trusts client-supplied X-Forwarded-For prefixes.
 */
export function extractTrustedClientIp(headers, remoteAddrHostname = null) {
  const cfIp = headers?.get?.('cf-connecting-ip')?.trim();
  if (cfIp) {
    return cfIp;
  }
  if (typeof remoteAddrHostname === 'string' && remoteAddrHostname.trim()) {
    return remoteAddrHostname.trim();
  }
  return 'unknown';
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-f]{64}$/i.test(hex)) {
    return null;
  }
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function importHmacKey(secret, cryptoObj = globalThis.crypto) {
  if (typeof secret !== 'string' || secret.length < 16) {
    throw new Error('HMAC secret is missing or too short.');
  }
  return cryptoObj.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

export async function computeHmacHex(key, message, cryptoObj = globalThis.crypto) {
  const sig = await cryptoObj.subtle.sign('HMAC', key, encoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Uses Web Crypto `crypto.subtle.verify` against either the stored 32-byte digest
 * or a fixed 32-byte dummy digest when no registry record exists, ensuring the
 * MAC verification path executes in both cases.
 */
export async function verifyDobMac({
  dobKey,
  email,
  dob,
  storedHexDigest,
  cryptoObj = globalThis.crypto,
}) {
  const hasRecord = typeof storedHexDigest === 'string' && /^[0-9a-f]{64}$/i.test(storedHexDigest);
  const macBytes = hexToBytes(hasRecord ? storedHexDigest : DUMMY_HEX_DIGEST);
  const messageBytes = encoder.encode(`${email.trim().toLowerCase()}:${dob.trim()}`);

  const macValid = await cryptoObj.subtle.verify('HMAC', dobKey, macBytes, messageBytes);
  return Boolean(hasRecord && macValid);
}

/**
 * Core request handler for `verify-dob`, dependency-injected for unit testing.
 */
export async function handleVerifyDobRequest({
  req,
  remoteAddrHostname = null,
  dobPepper,
  ipPepper,
  getUserFromJwt,
  getProfile,
  checkAndReserveAttempt,
  getRegistryHmac,
  recordVerificationSuccess,
  cryptoObj = globalThis.crypto,
  allowedOrigin = '*',
}) {
  const corsHeaders = {
    'Access-Control-Allow-Origin': allowedOrigin,
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
  };

  const jsonResponse = (status, body) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });

  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (req.method !== 'POST') {
    return jsonResponse(405, { error: 'Method not allowed.' });
  }

  const authHeader = req.headers.get('authorization') || '';
  const jwt = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!jwt) {
    return jsonResponse(401, { error: 'Authentication required.' });
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonResponse(400, { error: 'Invalid request payload.' });
  }

  const dob = typeof body?.dob === 'string' ? body.dob.trim() : '';
  if (!isValidDobInput(dob)) {
    return jsonResponse(400, { error: 'Please enter a valid date of birth (YYYY-MM-DD).' });
  }

  const user = await getUserFromJwt(jwt);
  if (!user?.id || !user?.email) {
    return jsonResponse(401, { error: 'Invalid or expired session.' });
  }

  const normalizedEmail = user.email.trim().toLowerCase();
  const provider = String(user.app_metadata?.provider || '').toLowerCase();
  const providers = Array.isArray(user.app_metadata?.providers)
    ? user.app_metadata.providers.map((p) => String(p).toLowerCase())
    : [];

  if (provider !== 'google' || !providers.includes('google') || !user.email_confirmed_at) {
    return jsonResponse(403, { error: 'Verified Google college account required.' });
  }

  const profile = await getProfile(user.id);
  if (!profile || profile.status !== 'active') {
    return jsonResponse(403, { error: 'Account is not active.' });
  }

  if (profile.dob_verified_at) {
    return jsonResponse(200, { verified: true });
  }

  const [dobKey, ipKey] = await Promise.all([
    importHmacKey(dobPepper, cryptoObj),
    importHmacKey(ipPepper, cryptoObj),
  ]);

  const clientIp = extractTrustedClientIp(req.headers, remoteAddrHostname);
  const ipHash = await computeHmacHex(ipKey, clientIp, cryptoObj);

  const reservation = await checkAndReserveAttempt({
    userId: user.id,
    email: normalizedEmail,
    ipHash,
  });

  if (!reservation?.allowed) {
    return jsonResponse(429, { error: LOCKED_OUT_MESSAGE });
  }

  const storedHexDigest = await getRegistryHmac(normalizedEmail);
  const matched = await verifyDobMac({
    dobKey,
    email: normalizedEmail,
    dob,
    storedHexDigest,
    cryptoObj,
  });

  if (!matched) {
    return jsonResponse(403, { error: UNIFORM_DOB_FAILURE_MESSAGE });
  }

  await recordVerificationSuccess({ userId: user.id, email: normalizedEmail });
  return jsonResponse(200, { verified: true });
}
