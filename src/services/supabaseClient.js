import { createClient } from '@supabase/supabase-js';
import { envConfig } from '../utils/env.js';

/**
 * Singleton Supabase browser client initialized strictly with the public/publishable key.
 * Row Level Security (RLS) enforces all data access rules on the backend.
 */
export const supabase = envConfig.isSupabaseConfigured
  ? createClient(envConfig.supabaseUrl, envConfig.supabasePublishableKey, {
      auth: {
        flowType: 'pkce',
        autoRefreshToken: true,
        persistSession: true,
        detectSessionInUrl: true,
      },
    })
  : null;

export function requireSupabase() {
  if (!supabase) {
    throw new Error(
      'Supabase client is not configured. Copy .env.example to .env and provide VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY.'
    );
  }
  return supabase;
}
