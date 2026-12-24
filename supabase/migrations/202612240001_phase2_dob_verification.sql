-- ============================================================================
-- Phase 2 — Stage 4E: College DOB Verification Schema, Rate Limits & RPCs
-- ============================================================================
-- Security model:
-- 1. Trusted DOB digests live in `private.student_dob_registry` (never exposed
--    via PostgREST Data API, zero privileges for anon/authenticated).
-- 2. Rate limiting tracks IP (HMAC-hashed), normalized email (persists across
--    auth.users deletion/recreation), and user_id atomically with deterministic
--    lock order: IP -> email -> user.
-- 3. `public.profiles.dob_verified_at` is protected by column grants and
--    `protect_privileged_profile_columns()`; only service_role/postgres may set
--    it, and `handle_user_updated()` revokes it if the user's email changes.
-- 4. `is_active_college_user()`, `is_admin()`, and profile self-updates
--    require `dob_verified_at IS NOT NULL`.
-- ============================================================================

-- 1. Private schema (not exposed via Supabase Data API)
create schema if not exists private;

revoke all on schema private from public, anon, authenticated;
grant usage on schema private to postgres, service_role;

-- 2. Authoritative keyed-HMAC DOB registry
create table if not exists private.student_dob_registry (
  email text primary key,
  dob_hmac text not null,
  source_batch text not null,
  imported_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint chk_registry_email_normalized check (email = lower(trim(email))),
  constraint chk_registry_allowed_domain check (public.is_allowed_college_email(email)),
  constraint chk_registry_dob_hmac_hex check (dob_hmac ~ '^[0-9a-f]{64}$')
);

-- 3. Separate email, user, and IP rate-limit tables
create table if not exists private.dob_email_rate_limits (
  email text primary key,
  failed_attempts integer not null default 0 check (failed_attempts >= 0),
  lockout_count integer not null default 0 check (lockout_count >= 0),
  locked_until timestamptz null,
  last_attempt_at timestamptz null,
  constraint chk_email_rl_normalized check (email = lower(trim(email)))
);

create table if not exists private.dob_user_rate_limits (
  user_id uuid primary key references auth.users (id) on delete cascade,
  failed_attempts integer not null default 0 check (failed_attempts >= 0),
  lockout_count integer not null default 0 check (lockout_count >= 0),
  locked_until timestamptz null,
  last_attempt_at timestamptz null
);

create table if not exists private.dob_ip_rate_limits (
  ip_hash text primary key,
  attempt_count integer not null default 0 check (attempt_count >= 0),
  window_started_at timestamptz not null default now(),
  locked_until timestamptz null,
  constraint chk_ip_rl_hmac_hex check (ip_hash ~ '^[0-9a-f]{64}$')
);

-- 4. Private DOB audit log (never stores raw DOBs or secrets)
create table if not exists private.dob_audit_log (
  id uuid primary key default gen_random_uuid(),
  action text not null check (
    action in ('registry_import', 'registry_update', 'admin_unlock', 'email_change_revocation')
  ),
  target_email text not null,
  actor text not null,
  reason text,
  created_at timestamptz not null default now()
);

revoke all on all tables in schema private from public, anon, authenticated;
grant select, insert, update, delete on all tables in schema private to postgres, service_role;

-- 5. Add dob_verified_at to public.profiles
alter table public.profiles
  add column if not exists dob_verified_at timestamptz null;

-- 6. Protect dob_verified_at from client mutation
create or replace function public.protect_privileged_profile_columns()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if current_user in ('service_role', 'postgres', 'supabase_admin') then
    return new;
  end if;

  if new.id is distinct from old.id
     or new.email is distinct from old.email
     or new.avatar_url is distinct from old.avatar_url
     or new.role is distinct from old.role
     or new.status is distinct from old.status
     or new.created_at is distinct from old.created_at
     or new.dob_verified_at is distinct from old.dob_verified_at then
    raise exception 'Insufficient privileges to modify protected profile fields.'
      using errcode = '42501';
  end if;

  return new;
end;
$$;

revoke all on function public.protect_privileged_profile_columns() from public, anon;
grant execute on function public.protect_privileged_profile_columns() to authenticated, service_role;

-- 7. Require dob_verified_at in authorization helpers & profile self-update policy
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.profiles p
    where p.id = auth.uid()
      and p.role = 'admin'
      and p.status = 'active'
      and p.dob_verified_at is not null
      and public.is_allowed_college_email(p.email)
      and public.is_current_auth_identity_valid()
  );
$$;

revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

create or replace function public.is_active_college_user()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.profiles p
    where p.id = auth.uid()
      and p.status = 'active'
      and p.dob_verified_at is not null
      and public.is_allowed_college_email(p.email)
      and public.is_current_auth_identity_valid()
  );
$$;

revoke all on function public.is_active_college_user() from public, anon;
grant execute on function public.is_active_college_user() to authenticated;

drop policy if exists "profiles_update_own_safe_fields" on public.profiles;
create policy "profiles_update_own_safe_fields"
  on public.profiles
  for update
  to authenticated
  using (
    auth.uid() = id
    and status = 'active'
    and dob_verified_at is not null
    and public.is_current_auth_identity_valid()
  )
  with check (
    auth.uid() = id
    and status = 'active'
    and dob_verified_at is not null
    and public.is_current_auth_identity_valid()
  );

-- 8. Revoke dob_verified_at when auth.users.email changes
create or replace function public.handle_user_updated()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_email text;
  v_old_email text;
  v_provider text;
  v_providers jsonb;
  v_email_changed boolean;
begin
  v_email := lower(trim(coalesce(new.email, '')));
  v_old_email := lower(trim(coalesce(old.email, '')));
  v_provider := lower(trim(coalesce(new.raw_app_meta_data ->> 'provider', '')));
  v_providers := coalesce(new.raw_app_meta_data -> 'providers', '[]'::jsonb);
  v_email_changed := v_email is distinct from v_old_email;

  if not public.is_allowed_college_email(v_email) then
    raise exception 'Only verified @drngpasc.ac.in college email accounts are permitted.'
      using errcode = '42501';
  end if;

  update public.profiles
  set email = v_email,
      dob_verified_at = case
        when v_email_changed then null
        else dob_verified_at
      end,
      status = case
        when new.email_confirmed_at is null
          or v_provider is distinct from 'google'
          or not (v_providers ? 'google')
        then 'suspended'
        else status
      end,
      updated_at = now()
  where id = new.id;

  if v_email_changed then
    insert into private.dob_audit_log (action, target_email, actor, reason)
    values ('email_change_revocation', v_email, 'auth.users_trigger', 'Email identity changed');
  end if;

  return new;
end;
$$;

revoke all on function public.handle_user_updated() from public, anon, authenticated;

-- 9. Service-role-only atomic rate-limit & verification RPCs
-- Deterministic lock order: IP -> email -> user
create or replace function public.dob_check_and_reserve_attempt(
  p_user_id uuid,
  p_email text,
  p_ip_hash text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_now timestamptz := now();
  v_email text := lower(trim(coalesce(p_email, '')));
  v_ip_row private.dob_ip_rate_limits%rowtype;
  v_email_row private.dob_email_rate_limits%rowtype;
  v_user_row private.dob_user_rate_limits%rowtype;
  v_new_ip_count integer;
  v_new_email_failures integer;
  v_new_email_lockouts integer;
  v_new_user_failures integer;
  v_new_user_lockouts integer;
begin
  if p_user_id is null or v_email = '' or p_ip_hash is null or p_ip_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'Invalid rate-limit reservation parameters.'
      using errcode = '22023';
  end if;

  insert into private.dob_ip_rate_limits (ip_hash, attempt_count, window_started_at)
  values (p_ip_hash, 0, v_now)
  on conflict (ip_hash) do nothing;

  insert into private.dob_email_rate_limits (email, failed_attempts, lockout_count)
  values (v_email, 0, 0)
  on conflict (email) do nothing;

  insert into private.dob_user_rate_limits (user_id, failed_attempts, lockout_count)
  values (p_user_id, 0, 0)
  on conflict (user_id) do nothing;

  -- Deterministic lock order: 1. IP -> 2. Email -> 3. User
  select * into v_ip_row
  from private.dob_ip_rate_limits
  where ip_hash = p_ip_hash
  for update;

  select * into v_email_row
  from private.dob_email_rate_limits
  where email = v_email
  for update;

  select * into v_user_row
  from private.dob_user_rate_limits
  where user_id = p_user_id
  for update;

  if (v_ip_row.locked_until is not null and v_ip_row.locked_until > v_now)
     or (v_email_row.locked_until is not null and v_email_row.locked_until > v_now)
     or (v_user_row.locked_until is not null and v_user_row.locked_until > v_now) then
    return jsonb_build_object('allowed', false, 'reason', 'locked');
  end if;

  -- IP sliding/window check: 30 attempts per 15 minutes
  if v_ip_row.window_started_at + interval '15 minutes' <= v_now then
    v_new_ip_count := 1;
    update private.dob_ip_rate_limits
    set attempt_count = v_new_ip_count,
        window_started_at = v_now,
        locked_until = null
    where ip_hash = p_ip_hash;
  else
    v_new_ip_count := v_ip_row.attempt_count + 1;
    if v_new_ip_count > 30 then
      update private.dob_ip_rate_limits
      set attempt_count = v_new_ip_count,
          locked_until = v_now + interval '15 minutes'
      where ip_hash = p_ip_hash;
      return jsonb_build_object('allowed', false, 'reason', 'ip_rate_limited');
    end if;

    update private.dob_ip_rate_limits
    set attempt_count = v_new_ip_count,
        locked_until = null
    where ip_hash = p_ip_hash;
  end if;

  -- Pessimistic reservation on email & user (5 failures -> 15m, repeat -> 24h)
  v_new_email_failures := v_email_row.failed_attempts + 1;
  if v_new_email_failures >= 5 then
    v_new_email_lockouts := v_email_row.lockout_count + 1;
    update private.dob_email_rate_limits
    set failed_attempts = 0,
        lockout_count = v_new_email_lockouts,
        locked_until = v_now + case when v_new_email_lockouts = 1 then interval '15 minutes' else interval '24 hours' end,
        last_attempt_at = v_now
    where email = v_email;
  else
    update private.dob_email_rate_limits
    set failed_attempts = v_new_email_failures,
        locked_until = null,
        last_attempt_at = v_now
    where email = v_email;
  end if;

  v_new_user_failures := v_user_row.failed_attempts + 1;
  if v_new_user_failures >= 5 then
    v_new_user_lockouts := v_user_row.lockout_count + 1;
    update private.dob_user_rate_limits
    set failed_attempts = 0,
        lockout_count = v_new_user_lockouts,
        locked_until = v_now + case when v_new_user_lockouts = 1 then interval '15 minutes' else interval '24 hours' end,
        last_attempt_at = v_now
    where user_id = p_user_id;
  else
    update private.dob_user_rate_limits
    set failed_attempts = v_new_user_failures,
        locked_until = null,
        last_attempt_at = v_now
    where user_id = p_user_id;
  end if;

  return jsonb_build_object('allowed', true);
end;
$$;

revoke all on function public.dob_check_and_reserve_attempt(uuid, text, text) from public, anon, authenticated;
grant execute on function public.dob_check_and_reserve_attempt(uuid, text, text) to service_role;

create or replace function public.dob_record_verification_success(
  p_user_id uuid,
  p_email text
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_email text := lower(trim(coalesce(p_email, '')));
  v_now timestamptz := now();
begin
  update public.profiles
  set dob_verified_at = coalesce(dob_verified_at, v_now),
      updated_at = v_now
  where id = p_user_id
    and lower(trim(email)) = v_email;

  update private.dob_email_rate_limits
  set failed_attempts = 0,
      locked_until = null,
      last_attempt_at = v_now
  where email = v_email;

  update private.dob_user_rate_limits
  set failed_attempts = 0,
      locked_until = null,
      last_attempt_at = v_now
  where user_id = p_user_id;
end;
$$;

revoke all on function public.dob_record_verification_success(uuid, text) from public, anon, authenticated;
grant execute on function public.dob_record_verification_success(uuid, text) to service_role;

create or replace function public.dob_get_registry_hmac(p_email text)
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select r.dob_hmac
  from private.student_dob_registry r
  where r.email = lower(trim(coalesce(p_email, '')))
  limit 1;
$$;

revoke all on function public.dob_get_registry_hmac(text) from public, anon, authenticated;
grant execute on function public.dob_get_registry_hmac(text) to service_role;

create or replace function public.dob_import_registry_batch(
  p_records jsonb,
  p_source_batch text,
  p_actor text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_item jsonb;
  v_email text;
  v_hmac text;
  v_existing_hmac text;
  v_inserted int := 0;
  v_updated int := 0;
  v_unchanged int := 0;
  v_invalidated int := 0;
  v_profile_rows int := 0;
  v_now timestamptz := now();
begin
  if p_records is null or jsonb_typeof(p_records) <> 'array' then
    raise exception 'p_records must be a JSON array.' using errcode = '22023';
  end if;

  if p_source_batch is null or trim(p_source_batch) = '' then
    raise exception 'p_source_batch is required.' using errcode = '22023';
  end if;

  for v_item in select * from jsonb_array_elements(p_records)
  loop
    v_email := lower(trim(coalesce(v_item ->> 'email', '')));
    v_hmac := lower(trim(coalesce(v_item ->> 'dob_hmac', '')));

    select r.dob_hmac into v_existing_hmac
    from private.student_dob_registry r
    where r.email = v_email
    for update;

    if not found then
      insert into private.student_dob_registry (email, dob_hmac, source_batch, imported_at, updated_at)
      values (v_email, v_hmac, trim(p_source_batch), v_now, v_now);
      v_inserted := v_inserted + 1;
    elsif v_existing_hmac is distinct from v_hmac then
      update private.student_dob_registry
      set dob_hmac = v_hmac,
          source_batch = trim(p_source_batch),
          updated_at = v_now
      where email = v_email;
      v_updated := v_updated + 1;

      update public.profiles
      set dob_verified_at = null,
          updated_at = v_now
      where lower(trim(email)) = v_email
        and dob_verified_at is not null;
      get diagnostics v_profile_rows = row_count;
      v_invalidated := v_invalidated + v_profile_rows;

      insert into private.dob_audit_log (action, target_email, actor, reason)
      values ('registry_update', v_email, coalesce(nullif(trim(p_actor), ''), 'importer'), trim(p_source_batch));
    else
      v_unchanged := v_unchanged + 1;
    end if;
  end loop;

  insert into private.dob_audit_log (action, target_email, actor, reason)
  values (
    'registry_import',
    '*batch*',
    coalesce(nullif(trim(p_actor), ''), 'importer'),
    format('batch=%s inserted=%s updated=%s unchanged=%s', trim(p_source_batch), v_inserted, v_updated, v_unchanged)
  );

  return jsonb_build_object(
    'inserted', v_inserted,
    'updated', v_updated,
    'unchanged', v_unchanged,
    'invalidated_profiles', v_invalidated
  );
end;
$$;

revoke all on function public.dob_import_registry_batch(jsonb, text, text) from public, anon, authenticated;
grant execute on function public.dob_import_registry_batch(jsonb, text, text) to service_role;

create or replace function public.dob_admin_unlock(
  p_email text,
  p_actor text,
  p_reason text
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_email text := lower(trim(coalesce(p_email, '')));
begin
  if v_email = '' then
    raise exception 'Email is required for admin unlock.' using errcode = '22023';
  end if;

  update private.dob_email_rate_limits
  set failed_attempts = 0,
      lockout_count = 0,
      locked_until = null
  where email = v_email;

  update private.dob_user_rate_limits u
  set failed_attempts = 0,
      lockout_count = 0,
      locked_until = null
  from auth.users au
  where au.id = u.user_id
    and lower(trim(au.email)) = v_email;

  insert into private.dob_audit_log (action, target_email, actor, reason)
  values (
    'admin_unlock',
    v_email,
    coalesce(nullif(trim(p_actor), ''), current_user),
    nullif(trim(coalesce(p_reason, '')), '')
  );
end;
$$;

revoke all on function public.dob_admin_unlock(text, text, text) from public, anon, authenticated;
grant execute on function public.dob_admin_unlock(text, text, text) to service_role;
