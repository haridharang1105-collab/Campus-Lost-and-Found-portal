import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.49.1';
import { handleVerifyDobRequest } from './dobVerifyCore.js';

Deno.serve(async (req, connInfo) => {
  const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
  const dobPepper = Deno.env.get('DOB_HMAC_PEPPER') ?? '';
  const ipPepper = Deno.env.get('IP_HMAC_PEPPER') ?? '';
  const allowedOrigin = Deno.env.get('PORTAL_ALLOWED_ORIGIN') ?? '*';

  if (!supabaseUrl || !serviceRoleKey || !dobPepper || !ipPepper) {
    return new Response(JSON.stringify({ error: 'Verification service is not configured.' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  return handleVerifyDobRequest({
    req,
    remoteAddrHostname: connInfo?.remoteAddr?.hostname ?? null,
    dobPepper,
    ipPepper,
    allowedOrigin,
    getUserFromJwt: async (jwt) => {
      const { data, error } = await supabaseAdmin.auth.getUser(jwt);
      if (error) return null;
      return data?.user ?? null;
    },
    getProfile: async (userId) => {
      const { data, error } = await supabaseAdmin
        .from('profiles')
        .select('id, status, dob_verified_at')
        .eq('id', userId)
        .maybeSingle();
      if (error) throw error;
      return data;
    },
    checkAndReserveAttempt: async ({ userId, email, ipHash }) => {
      const { data, error } = await supabaseAdmin.rpc('dob_check_and_reserve_attempt', {
        p_user_id: userId,
        p_email: email,
        p_ip_hash: ipHash,
      });
      if (error) throw error;
      return data;
    },
    getRegistryHmac: async (email) => {
      const { data, error } = await supabaseAdmin.rpc('dob_get_registry_hmac', {
        p_email: email,
      });
      if (error) throw error;
      return data;
    },
    recordVerificationSuccess: async ({ userId, email }) => {
      const { error } = await supabaseAdmin.rpc('dob_record_verification_success', {
        p_user_id: userId,
        p_email: email,
      });
      if (error) throw error;
    },
  });
});
