-- ============================================================================
-- Phase 2: Authentication, College Domain Enforcement & Profiles Schema
-- ============================================================================
-- Security model:
-- 1. College domain & provider enforcement runs server-side in PostgreSQL via:
--    a) Supabase Auth Hook: public.before_user_created(jsonb)
--       - Enforces server-controlled app_metadata.provider = 'google'
--       - Enforces normalized email domain against public.allowed_domains
--       - Never trusts user_metadata for verification or provider identity
--    b) Fail-closed triggers on auth.users:
--       - public.handle_new_user() (AFTER INSERT)
--       - public.handle_user_updated() (AFTER UPDATE of email/confirmation/app_metadata)
--    c) Live auth identity check & RLS helpers:
--       - public.is_current_auth_identity_valid()
--       - public.is_admin(), public.is_active_college_user()
-- 2. Role & status integrity:
--    - New users always receive role = 'student' and status = 'active'.
--    - Frontend/REST clients cannot insert profiles or mutate role/status/email.
--    - Admin promotion is performed only via trusted postgres/service_role sessions.
-- ============================================================================

-- 1. Shared updated_at trigger function
create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

revoke all on function public.set_updated_at() from public, anon;
grant execute on function public.set_updated_at() to authenticated, service_role;

-- 2. Allowed college email domains configuration table
create table if not exists public.allowed_domains (
  domain text primary key,
  allow_subdomains boolean not null default false,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  constraint chk_allowed_domains_lowercase check (domain = lower(trim(domain))),
  constraint chk_allowed_domains_no_wildcards check (domain !~ '[%_\s]')
);

-- Ensure constraints exist even if table was created by an earlier Phase 2 draft
do $$
begin
  if not exists (
    select 1
    from pg_constraint
    where conname = 'chk_allowed_domains_lowercase'
      and conrelid = 'public.allowed_domains'::regclass
  ) then
    alter table public.allowed_domains
      add constraint chk_allowed_domains_lowercase check (domain = lower(trim(domain)));
  end if;

  if not exists (
    select 1
    from pg_constraint
    where conname = 'chk_allowed_domains_no_wildcards'
      and conrelid = 'public.allowed_domains'::regclass
  ) then
    alter table public.allowed_domains
      add constraint chk_allowed_domains_no_wildcards check (domain !~ '[%_\s]');
  end if;
end;
$$;

alter table public.allowed_domains enable row level security;

revoke all on table public.allowed_domains from public, anon, authenticated;
grant select on table public.allowed_domains to authenticated, supabase_auth_admin, service_role;

drop policy if exists "allowed_domains_select_authenticated" on public.allowed_domains;
create policy "allowed_domains_select_authenticated"
  on public.allowed_domains
  for select
  to authenticated
  using (is_active = true);

-- Seed the approved college email domain without overwriting future admin changes on re-run
insert into public.allowed_domains (domain, allow_subdomains, is_active)
values ('drngpasc.ac.in', false, true)
on conflict (domain) do nothing;

-- 3. Authoritative email normalization & college domain check
create or replace function public.is_allowed_college_email(p_email text)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_email text;
  v_local text;
  v_domain text;
  v_at_count int;
begin
  if p_email is null then
    return false;
  end if;

  v_email := lower(trim(p_email));

  -- Reject empty strings, whitespace, or multiple '@' symbols
  if v_email = '' or v_email ~ '\s' then
    return false;
  end if;

  v_at_count := array_length(string_to_array(v_email, '@'), 1) - 1;
  if v_at_count <> 1 then
    return false;
  end if;

  v_local := split_part(v_email, '@', 1);
  v_domain := split_part(v_email, '@', 2);

  if v_local = ''
     or v_domain = ''
     or position('.' in v_domain) = 0
     or left(v_domain, 1) = '.'
     or right(v_domain, 1) = '.' then
    return false;
  end if;

  return exists (
    select 1
    from public.allowed_domains d
    where d.is_active = true
      and (
        v_domain = d.domain
        or (
          d.allow_subdomains = true
          and right(v_domain, length(d.domain) + 1) = ('.' || d.domain)
        )
      )
  );
end;
$$;

revoke all on function public.is_allowed_college_email(text) from public, anon;
grant execute on function public.is_allowed_college_email(text) to authenticated, supabase_auth_admin, service_role;

-- 4. Profiles table
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null unique,
  full_name text not null check (char_length(trim(full_name)) between 1 and 120),
  avatar_url text,
  role text not null default 'student' check (role in ('student', 'admin')),
  status text not null default 'active' check (status in ('active', 'suspended')),
  department text check (department is null or char_length(trim(department)) <= 100),
  graduation_year integer check (graduation_year is null or (graduation_year between 2000 and 2100)),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint chk_profiles_email_normalized check (email = lower(trim(email))),
  constraint chk_profiles_allowed_domain check (public.is_allowed_college_email(email))
);

create index if not exists idx_profiles_role on public.profiles (role);
create index if not exists idx_profiles_status on public.profiles (status);

drop trigger if exists trg_profiles_set_updated_at on public.profiles;
create trigger trg_profiles_set_updated_at
  before update on public.profiles
  for each row
  execute function public.set_updated_at();

alter table public.profiles enable row level security;

revoke all on table public.profiles from public, anon, authenticated;
grant select, update (full_name, department, graduation_year) on table public.profiles to authenticated;

-- 5. Live auth.users identity check & security helper functions
-- Verifies current auth.uid() against auth.users so changes to email, provider,
-- or confirmation state revoke authorization immediately without waiting for JWT expiry.
create or replace function public.is_current_auth_identity_valid()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from auth.users u
    where u.id = auth.uid()
      and u.email_confirmed_at is not null
      and lower(trim(coalesce(u.raw_app_meta_data ->> 'provider', ''))) = 'google'
      and coalesce(u.raw_app_meta_data -> 'providers', '[]'::jsonb) ? 'google'
      and public.is_allowed_college_email(u.email)
  );
$$;

revoke all on function public.is_current_auth_identity_valid() from public, anon;
grant execute on function public.is_current_auth_identity_valid() to authenticated;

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
      and public.is_allowed_college_email(p.email)
      and public.is_current_auth_identity_valid()
  );
$$;

revoke all on function public.is_active_college_user() from public, anon;
grant execute on function public.is_active_college_user() to authenticated;

-- 6. Prevent clients from mutating role, status, email, avatar_url, id, or created_at
-- SECURITY INVOKER so current_user reflects the true caller ('authenticated', 'anon',
-- 'service_role', or 'postgres' including SECURITY DEFINER auth.users sync triggers).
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
     or new.created_at is distinct from old.created_at then
    raise exception 'Insufficient privileges to modify protected profile fields.'
      using errcode = '42501';
  end if;

  return new;
end;
$$;

revoke all on function public.protect_privileged_profile_columns() from public, anon;
grant execute on function public.protect_privileged_profile_columns() to authenticated, service_role;

drop trigger if exists trg_protect_privileged_profile_columns on public.profiles;
create trigger trg_protect_privileged_profile_columns
  before update on public.profiles
  for each row
  execute function public.protect_privileged_profile_columns();

-- 7. Profiles RLS policies
-- Note: No INSERT or DELETE policies for authenticated/anon. Profiles are provisioned
-- exclusively by the auth.users trigger after domain & provider validation.
drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own"
  on public.profiles
  for select
  to authenticated
  using (auth.uid() = id and public.is_current_auth_identity_valid());

drop policy if exists "profiles_select_admin" on public.profiles;
create policy "profiles_select_admin"
  on public.profiles
  for select
  to authenticated
  using (public.is_admin());

drop policy if exists "profiles_update_own_safe_fields" on public.profiles;
create policy "profiles_update_own_safe_fields"
  on public.profiles
  for update
  to authenticated
  using (auth.uid() = id and status = 'active' and public.is_current_auth_identity_valid())
  with check (auth.uid() = id and status = 'active' and public.is_current_auth_identity_valid());

-- 8. Supabase Auth Hook: Before User Created
-- Wire in Supabase Dashboard -> Authentication -> Hooks -> Before User Created (Postgres Function)
-- Security: Relies ONLY on server-controlled app_metadata and email, never user_metadata.
create or replace function public.before_user_created(event jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_email text;
  v_provider text;
  v_providers jsonb;
begin
  v_email := lower(trim(coalesce(event -> 'user' ->> 'email', '')));
  v_provider := lower(trim(coalesce(event -> 'user' -> 'app_metadata' ->> 'provider', '')));
  v_providers := coalesce(event -> 'user' -> 'app_metadata' -> 'providers', '[]'::jsonb);

  if v_provider is distinct from 'google' or not (v_providers ? 'google') then
    return jsonb_build_object(
      'error', jsonb_build_object(
        'http_code', 403,
        'message', 'Only Google college sign-in is allowed for this portal.'
      )
    );
  end if;

  if not public.is_allowed_college_email(v_email) then
    return jsonb_build_object(
      'error', jsonb_build_object(
        'http_code', 403,
        'message', 'Only verified @drngpasc.ac.in college email accounts are allowed.'
      )
    );
  end if;

  return '{}'::jsonb;
end;
$$;

revoke all on function public.before_user_created(jsonb) from public, anon, authenticated;
grant usage on schema public to supabase_auth_admin;
grant select on table public.allowed_domains to supabase_auth_admin;
grant execute on function public.is_allowed_college_email(text) to supabase_auth_admin;
grant execute on function public.before_user_created(jsonb) to supabase_auth_admin;

-- 9. Fail-closed auth.users triggers for profile provisioning & synchronization
-- 9a. Provision profile on auth.users INSERT
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_email text;
  v_provider text;
  v_providers jsonb;
  v_display_name text;
  v_avatar_url text;
begin
  v_email := lower(trim(coalesce(new.email, '')));
  v_provider := lower(trim(coalesce(new.raw_app_meta_data ->> 'provider', '')));
  v_providers := coalesce(new.raw_app_meta_data -> 'providers', '[]'::jsonb);

  if v_provider is distinct from 'google'
     or not (v_providers ? 'google')
     or new.email_confirmed_at is null then
    raise exception 'Verified Google college authentication is required.'
      using errcode = '42501';
  end if;

  if not public.is_allowed_college_email(v_email) then
    raise exception 'Only verified @drngpasc.ac.in college email accounts are permitted.'
      using errcode = '42501';
  end if;

  -- Non-privileged display attributes only (strictly sanitized and bounded)
  v_display_name := nullif(
    trim(coalesce(
      new.raw_user_meta_data ->> 'full_name',
      new.raw_user_meta_data ->> 'name',
      split_part(v_email, '@', 1)
    )),
    ''
  );
  if v_display_name is null then
    v_display_name := 'Student';
  end if;
  v_display_name := left(v_display_name, 120);

  v_avatar_url := nullif(
    trim(coalesce(
      new.raw_user_meta_data ->> 'avatar_url',
      new.raw_user_meta_data ->> 'picture',
      ''
    )),
    ''
  );

  -- Explicitly force role = 'student' and status = 'active'.
  -- Never read role or status from raw_user_meta_data.
  insert into public.profiles (id, email, full_name, avatar_url, role, status)
  values (new.id, v_email, v_display_name, v_avatar_url, 'student', 'active')
  on conflict (id) do update
    set avatar_url = coalesce(public.profiles.avatar_url, excluded.avatar_url),
        updated_at = now();

  return new;
end;
$$;

revoke all on function public.handle_new_user() from public, anon, authenticated;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row
  execute function public.handle_new_user();

-- 9b. Synchronize / fail-closed on auth.users UPDATE (email, confirmation, provider)
create or replace function public.handle_user_updated()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_email text;
  v_provider text;
  v_providers jsonb;
begin
  v_email := lower(trim(coalesce(new.email, '')));
  v_provider := lower(trim(coalesce(new.raw_app_meta_data ->> 'provider', '')));
  v_providers := coalesce(new.raw_app_meta_data -> 'providers', '[]'::jsonb);

  -- Reject any attempt to change an account's email to a non-college domain
  if not public.is_allowed_college_email(v_email) then
    raise exception 'Only verified @drngpasc.ac.in college email accounts are permitted.'
      using errcode = '42501';
  end if;

  -- Keep normalized email synced, and suspend profile immediately if confirmation
  -- or Google provider status is lost after account creation
  update public.profiles
  set email = v_email,
      status = case
        when new.email_confirmed_at is null
          or v_provider is distinct from 'google'
          or not (v_providers ? 'google')
        then 'suspended'
        else status
      end,
      updated_at = now()
  where id = new.id;

  return new;
end;
$$;

revoke all on function public.handle_user_updated() from public, anon, authenticated;

drop trigger if exists on_auth_user_updated on auth.users;
create trigger on_auth_user_updated
  after update of email, email_confirmed_at, raw_app_meta_data on auth.users
  for each row
  when (
    old.email is distinct from new.email
    or old.email_confirmed_at is distinct from new.email_confirmed_at
    or old.raw_app_meta_data is distinct from new.raw_app_meta_data
  )
  execute function public.handle_user_updated();
