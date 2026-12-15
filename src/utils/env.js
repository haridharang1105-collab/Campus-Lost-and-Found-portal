/**
 * Reads and parses public Vite environment variables.
 * Only non-secret publishable configuration belongs here.
 */

function parseCsvList(value) {
  if (!value || typeof value !== 'string') return [];
  return value
    .split(',')
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
}

export function getEnvConfig(env = import.meta.env) {
  const supabaseUrl = (env.VITE_SUPABASE_URL || '').trim();
  const supabasePublishableKey = (
    env.VITE_SUPABASE_PUBLISHABLE_KEY ||
    env.VITE_SUPABASE_ANON_KEY ||
    ''
  ).trim();

  const hasValidSupabaseUrl =
    /^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(supabaseUrl) ||
    /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(supabaseUrl);

  const hasValidKey =
    Boolean(supabasePublishableKey) &&
    !supabasePublishableKey.includes('your_key_here') &&
    !supabasePublishableKey.includes('your-project-id');

  const allowedDomains =
    env.VITE_ALLOWED_EMAIL_DOMAINS !== undefined
      ? parseCsvList(env.VITE_ALLOWED_EMAIL_DOMAINS)
      : ['drngpasc.ac.in'];

  return {
    supabaseUrl,
    supabasePublishableKey,
    allowedDomains,
    allowSubdomains: String(env.VITE_ALLOW_SUBDOMAINS || 'false').toLowerCase() === 'true',
    campusName: (env.VITE_CAMPUS_NAME || 'DRNGPASC Campus').trim(),
    isSupabaseConfigured: hasValidSupabaseUrl && hasValidKey,
  };
}

export const envConfig = getEnvConfig();
