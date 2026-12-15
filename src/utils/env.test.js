import { describe, expect, it } from 'vitest';
import { getEnvConfig } from './env.js';

describe('getEnvConfig', () => {
  it('marks Supabase unconfigured when placeholder values are present', () => {
    const config = getEnvConfig({
      VITE_SUPABASE_URL: 'https://your-project-id.supabase.co',
      VITE_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_your_key_here',
      VITE_ALLOWED_EMAIL_DOMAINS: 'college.edu, students.college.edu',
      VITE_ALLOW_SUBDOMAINS: 'false',
      VITE_CAMPUS_NAME: 'State Tech',
    });

    expect(config.isSupabaseConfigured).toBe(false);
    expect(config.allowedDomains).toEqual(['college.edu', 'students.college.edu']);
    expect(config.allowSubdomains).toBe(false);
    expect(config.campusName).toBe('State Tech');
  });

  it('marks Supabase configured when valid project URL and publishable key are set', () => {
    const config = getEnvConfig({
      VITE_SUPABASE_URL: 'https://abcdefghij.supabase.co',
      VITE_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_real_public_token',
      VITE_ALLOWED_EMAIL_DOMAINS: 'Campus.EDU',
      VITE_ALLOW_SUBDOMAINS: 'true',
    });

    expect(config.isSupabaseConfigured).toBe(true);
    expect(config.allowedDomains).toEqual(['campus.edu']);
    expect(config.allowSubdomains).toBe(true);
  });
});
