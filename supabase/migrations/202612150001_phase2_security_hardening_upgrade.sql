-- ============================================================================
-- Phase 2 Upgrade Migration (Safe for databases with earlier Phase 2 SQL)
-- Applies missing constraints/policies, removes temporary GUC bypass, adds live
-- auth.users identity checks, and adds auth.users UPDATE synchronization.
-- Requires 202612140001_phase2_auth_and_profiles.sql (or earlier draft) first.
-- ============================================================================

-- 1. Ensure allowed_domains constraints & RLS policy exist safely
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

-- 2. Harden set_updated_at search_path & privileges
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

-- 3. Harden domain check without LIKE wildcards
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

-- 4. Add live auth.users identity validation & update helpers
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

-- 5. Remove GUC bypass from protect_privileged_profile_columns() using SECURITY INVOKER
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

-- 6. Ensure profiles constraints, table grants & RLS policies are hardened
do $$
begin
  if not exists (
    select 1
    from pg_constraint
    where conname = 'chk_profiles_email_normalized'
      and conrelid = 'public.profiles'::regclass
  ) then
    alter table public.profiles
      add constraint chk_profiles_email_normalized check (email = lower(trim(email)));
  end if;

  if not exists (
    select 1
    from pg_constraint
    where conname = 'chk_profiles_allowed_domain'
      and conrelid = 'public.profiles'::regclass
  ) then
    alter table public.profiles
      add constraint chk_profiles_allowed_domain check (public.is_allowed_college_email(email));
  end if;
end;
$$;

alter table public.profiles enable row level security;

revoke all on table public.profiles from public, anon, authenticated;
grant select, update (full_name, department, graduation_year) on table public.profiles to authenticated;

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

-- 7. Update auth.users triggers for INSERT and UPDATE sync/enforcement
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

  if not public.is_allowed_college_email(v_email) then
    raise exception 'Only verified @drngpasc.ac.in college email accounts are permitted.'
      using errcode = '42501';
  end if;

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
