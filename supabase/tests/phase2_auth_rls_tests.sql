-- ============================================================================
-- Phase 2: Database Verification & Negative Security Tests
-- ============================================================================
-- SECTION A (This Script): Runs inside a rolled-back transaction in the
-- Supabase Dashboard SQL Editor (executed as role `postgres`).
--   Design notes:
--   - Uses explicit `IF ... THEN RAISE EXCEPTION ...; END IF;` instead of
--     PL/pgSQL `ASSERT` so disabled `plpgsql.check_asserts` can NEVER cause
--     false-positive test results.
--   - Uses TOP-LEVEL SQL `SET LOCAL ROLE` / `RESET ROLE` between focused DO
--     blocks rather than switching roles inside PL/pgSQL DO blocks.
--   - Synthetic user IDs persist across role transitions via transaction-local
--     settings (`test.uid1`, `test.uid2`).
--   - Negative tests assert BOTH SQLSTATE (`42501`) AND exact `MESSAGE_TEXT`
--     via `GET STACKED DIAGNOSTICS`.
--
-- SECTION B (Requires Real Auth Signup — CANNOT be tested in rolled-back SQL):
--   - Live Google OAuth redirect + PKCE code exchange in browser
--   - Supabase GoTrue invoking Dashboard-wired `before_user_created` hook
--   - Dashboard Email/Password provider disabled check
--   - Live PostgREST JWT calls from browser DevTools
-- ============================================================================

begin;

-- 1. Domain validation & Auth Hook checks (executed as postgres)
do $$
declare
  v_reject_domain jsonb;
  v_reject_provider jsonb;
  v_accept jsonb;
begin
  if public.is_allowed_college_email('24ugcca00112@drngpasc.ac.in') is distinct from true then
    raise exception 'TEST FAILED [1a]: Expected valid student email to pass';
  end if;

  if public.is_allowed_college_email('  24UGCCA00112@DRNGPASC.AC.IN  ') is distinct from true then
    raise exception 'TEST FAILED [1b]: Expected uppercase/whitespace-padded college email to pass';
  end if;

  if public.is_allowed_college_email('student@gmail.com') is distinct from false then
    raise exception 'TEST FAILED [1c]: Expected personal gmail to be rejected';
  end if;

  if public.is_allowed_college_email('fake@sub.drngpasc.ac.in') is distinct from false then
    raise exception 'TEST FAILED [1d]: Expected subdomain to be rejected when allow_subdomains = false';
  end if;

  if public.is_allowed_college_email('evil@drngpasc.ac.in.attacker.com') is distinct from false then
    raise exception 'TEST FAILED [1e]: Expected domain suffix spoofing to be rejected';
  end if;

  if public.is_allowed_college_email('a@b@drngpasc.ac.in') is distinct from false then
    raise exception 'TEST FAILED [1f]: Expected multiple @ symbols to be rejected';
  end if;

  if public.is_allowed_college_email('bad@.drngpasc.ac.in') is distinct from false then
    raise exception 'TEST FAILED [1g]: Expected leading dot domain to be rejected';
  end if;

  v_reject_domain := public.before_user_created(
    jsonb_build_object(
      'user', jsonb_build_object(
        'email', 'user@gmail.com',
        'app_metadata', jsonb_build_object('provider', 'google', 'providers', jsonb_build_array('google'))
      )
    )
  );
  if (v_reject_domain -> 'error' ->> 'http_code')::int is distinct from 403 then
    raise exception 'TEST FAILED [1h]: Expected before_user_created hook to return 403 for gmail';
  end if;

  v_reject_provider := public.before_user_created(
    jsonb_build_object(
      'user', jsonb_build_object(
        'email', '24ugcca00112@drngpasc.ac.in',
        'app_metadata', jsonb_build_object('provider', 'email', 'providers', jsonb_build_array('email')),
        'user_metadata', jsonb_build_object('email_verified', true)
      )
    )
  );
  if (v_reject_provider -> 'error' ->> 'http_code')::int is distinct from 403 then
    raise exception 'TEST FAILED [1i]: Expected before_user_created hook to reject non-Google provider even with spoofed user_metadata';
  end if;

  v_accept := public.before_user_created(
    jsonb_build_object(
      'user', jsonb_build_object(
        'email', '  24UGCCA00112@DRNGPASC.AC.IN  ',
        'app_metadata', jsonb_build_object('provider', 'google', 'providers', jsonb_build_array('google'))
      )
    )
  );
  if v_accept is distinct from '{}'::jsonb then
    raise exception 'TEST FAILED [1j]: Expected before_user_created hook to accept normalized Google college email';
  end if;

  -- 1k. Catalog privilege assertions for supabase_auth_admin (no SET ROLE required)
  if pg_catalog.has_schema_privilege('supabase_auth_admin', 'public', 'USAGE') is distinct from true then
    raise exception 'TEST FAILED [1k]: Expected supabase_auth_admin to have USAGE on schema public';
  end if;

  if pg_catalog.has_table_privilege('supabase_auth_admin', 'public.allowed_domains', 'SELECT') is distinct from true then
    raise exception 'TEST FAILED [1k]: Expected supabase_auth_admin to have SELECT on public.allowed_domains';
  end if;

  if pg_catalog.has_function_privilege('supabase_auth_admin', 'public.is_allowed_college_email(text)', 'EXECUTE') is distinct from true then
    raise exception 'TEST FAILED [1k]: Expected supabase_auth_admin to have EXECUTE on is_allowed_college_email(text)';
  end if;

  if pg_catalog.has_function_privilege('supabase_auth_admin', 'public.before_user_created(jsonb)', 'EXECUTE') is distinct from true then
    raise exception 'TEST FAILED [1k]: Expected supabase_auth_admin to have EXECUTE on before_user_created(jsonb)';
  end if;

  if pg_catalog.has_table_privilege('supabase_auth_admin', 'public.profiles', 'SELECT') is distinct from false then
    raise exception 'TEST FAILED [1k]: Expected supabase_auth_admin NOT to have SELECT on public.profiles';
  end if;
end;
$$;

-- 2. auth.users provisioning & fail-closed INSERT trigger checks (executed as postgres)
do $$
declare
  v_uid1 uuid := gen_random_uuid();
  v_uid2 uuid := gen_random_uuid();
  v_uid_bad uuid := gen_random_uuid();
  v_failed boolean;
  v_err_msg text;
  v_role text;
  v_status text;
begin
  perform set_config('test.uid1', v_uid1::text, true);
  perform set_config('test.uid2', v_uid2::text, true);

  -- 2a. External domain rejected on auth.users INSERT
  v_failed := false;
  v_err_msg := '';
  begin
    insert into auth.users (
      instance_id, id, aud, role, email, encrypted_password,
      email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at
    )
    values (
      '00000000-0000-0000-0000-000000000000', v_uid_bad, 'authenticated', 'authenticated',
      'outsider@gmail.com', '', now(),
      '{"provider":"google","providers":["google"]}'::jsonb,
      '{"full_name":"Outsider"}'::jsonb, now(), now()
    );
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg is distinct from 'Only verified @drngpasc.ac.in college email accounts are permitted.' then
    raise exception 'TEST FAILED [2a]: Expected handle_new_user domain error, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 2b. Unconfirmed / non-Google signup rejected even with spoofed user_metadata
  v_failed := false;
  v_err_msg := '';
  begin
    insert into auth.users (
      instance_id, id, aud, role, email, encrypted_password,
      email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at
    )
    values (
      '00000000-0000-0000-0000-000000000000', v_uid_bad, 'authenticated', 'authenticated',
      'spoofed@drngpasc.ac.in', '', null,
      '{"provider":"email","providers":["email"]}'::jsonb,
      '{"email_verified":true,"role":"admin"}'::jsonb, now(), now()
    );
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg is distinct from 'Verified Google college authentication is required.' then
    raise exception 'TEST FAILED [2b]: Expected handle_new_user provider/confirmation error, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 2c. Valid Google college users provision strictly as role = 'student', status = 'active'
  insert into auth.users (
    instance_id, id, aud, role, email, encrypted_password,
    email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at
  )
  values
    (
      '00000000-0000-0000-0000-000000000000', v_uid1, 'authenticated', 'authenticated',
      '24ugcca00112@drngpasc.ac.in', '', now(),
      '{"provider":"google","providers":["google"]}'::jsonb,
      '{"full_name":"Student One","role":"admin","status":"suspended"}'::jsonb, now(), now()
    ),
    (
      '00000000-0000-0000-0000-000000000000', v_uid2, 'authenticated', 'authenticated',
      '24ugcca00113@drngpasc.ac.in', '', now(),
      '{"provider":"google","providers":["google"]}'::jsonb,
      '{"full_name":"Student Two"}'::jsonb, now(), now()
    );

  select role, status into v_role, v_status from public.profiles where id = v_uid1;
  if v_role is distinct from 'student' then
    raise exception 'TEST FAILED [2c]: Expected role=student regardless of user_metadata, got: %', v_role;
  end if;
  if v_status is distinct from 'active' then
    raise exception 'TEST FAILED [2c]: Expected status=active regardless of user_metadata, got: %', v_status;
  end if;
end;
$$;

-- 3. Switch at TOP-LEVEL SQL to `anon` and verify profiles cannot be read or modified
set local role anon;

do $$
declare
  v_failed boolean;
  v_err_msg text;
begin
  if current_user is distinct from 'anon' then
    raise exception 'TEST FAILED [3a]: Expected execution under anon role, got %', current_user;
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    perform count(*) from public.profiles;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table profiles%' then
    raise exception 'TEST FAILED [3b]: Expected anon SELECT on profiles to be denied, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    insert into public.allowed_domains (domain) values ('evil.com');
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table allowed_domains%' then
    raise exception 'TEST FAILED [3c]: Expected anon INSERT on allowed_domains to be denied, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 3d. Anonymous user cannot SELECT from allowed_domains
  v_failed := false;
  v_err_msg := '';
  begin
    perform count(*) from public.allowed_domains;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table allowed_domains%' then
    raise exception 'TEST FAILED [3d]: Expected anon SELECT on allowed_domains to be denied, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 3e-3i. Anonymous user cannot execute protected helper or hook functions
  v_failed := false;
  v_err_msg := '';
  begin
    perform public.is_admin();
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for function is_admin%' then
    raise exception 'TEST FAILED [3e]: Expected anon EXECUTE on is_admin() to be denied, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    perform public.is_active_college_user();
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for function is_active_college_user%' then
    raise exception 'TEST FAILED [3f]: Expected anon EXECUTE on is_active_college_user() to be denied, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    perform public.is_current_auth_identity_valid();
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for function is_current_auth_identity_valid%' then
    raise exception 'TEST FAILED [3g]: Expected anon EXECUTE on is_current_auth_identity_valid() to be denied, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    perform public.is_allowed_college_email('24ugcca00112@drngpasc.ac.in');
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for function is_allowed_college_email%' then
    raise exception 'TEST FAILED [3h]: Expected anon EXECUTE on is_allowed_college_email(text) to be denied, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    perform public.before_user_created('{}'::jsonb);
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for function before_user_created%' then
    raise exception 'TEST FAILED [3i]: Expected anon EXECUTE on before_user_created(jsonb) to be denied, got: %', coalesce(v_err_msg, '<none>');
  end if;
end;
$$;

-- 4. Switch at TOP-LEVEL SQL to `authenticated` as Student 1
reset role;
set local role authenticated;
select set_config(
  'request.jwt.claims',
  jsonb_build_object('sub', current_setting('test.uid1'), 'role', 'authenticated')::text,
  true
);
select set_config('request.jwt.claim.sub', current_setting('test.uid1'), true);

do $$
declare
  v_uid1 uuid := current_setting('test.uid1')::uuid;
  v_uid2 uuid := current_setting('test.uid2')::uuid;
  v_count int;
  v_updated_count int;
  v_failed boolean;
  v_err_msg text;
begin
  if current_user is distinct from 'authenticated' then
    raise exception 'TEST FAILED [4a]: Expected execution under authenticated role, got %', current_user;
  end if;

  -- 4b. SELECT isolation between students
  select count(*) into v_count from public.profiles;
  if v_count is distinct from 1 then
    raise exception 'TEST FAILED [4b]: Expected Student 1 to see 1 profile row, got %', v_count;
  end if;

  select count(*) into v_count from public.profiles where id = v_uid2;
  if v_count is distinct from 0 then
    raise exception 'TEST FAILED [4b]: Expected Student 1 to see 0 rows for Student 2, got %', v_count;
  end if;

  -- 4c. Safe field UPDATE on own row vs cross-user UPDATE
  update public.profiles set department = 'CS' where id = v_uid1;
  get diagnostics v_updated_count = row_count;
  if v_updated_count is distinct from 1 then
    raise exception 'TEST FAILED [4c]: Expected Student 1 safe update to affect 1 row, got %', v_updated_count;
  end if;

  update public.profiles set department = 'Tampered' where id = v_uid2;
  get diagnostics v_updated_count = row_count;
  if v_updated_count is distinct from 0 then
    raise exception 'TEST FAILED [4c]: Expected Student 1 cross-user update to affect 0 rows, got %', v_updated_count;
  end if;

  if public.is_admin() is distinct from false then
    raise exception 'TEST FAILED [4c]: Expected Student 1 is_admin() to be false';
  end if;

  -- 4d. Role escalation blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    update public.profiles set role = 'admin' where id = v_uid1;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or (
    v_err_msg not like '%permission denied for table profiles%'
    and v_err_msg is distinct from 'Insufficient privileges to modify protected profile fields.'
  ) then
    raise exception 'TEST FAILED [4d]: Expected role escalation block, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4e. Status modification blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    update public.profiles set status = 'suspended' where id = v_uid1;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or (
    v_err_msg not like '%permission denied for table profiles%'
    and v_err_msg is distinct from 'Insufficient privileges to modify protected profile fields.'
  ) then
    raise exception 'TEST FAILED [4e]: Expected status modification block, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4f. Protected email column modification blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    update public.profiles set email = 'other@drngpasc.ac.in' where id = v_uid1;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or (
    v_err_msg not like '%permission denied for table profiles%'
    and v_err_msg is distinct from 'Insufficient privileges to modify protected profile fields.'
  ) then
    raise exception 'TEST FAILED [4f]: Expected email modification block, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4g. Protected avatar_url column modification blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    update public.profiles set avatar_url = 'https://evil.example/avatar.png' where id = v_uid1;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or (
    v_err_msg not like '%permission denied for table profiles%'
    and v_err_msg is distinct from 'Insufficient privileges to modify protected profile fields.'
  ) then
    raise exception 'TEST FAILED [4g]: Expected avatar_url modification block, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4h. Protected id column modification blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    update public.profiles set id = gen_random_uuid() where id = v_uid1;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or (
    v_err_msg not like '%permission denied for table profiles%'
    and v_err_msg is distinct from 'Insufficient privileges to modify protected profile fields.'
  ) then
    raise exception 'TEST FAILED [4h]: Expected id modification block, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4i. Protected created_at and updated_at column modifications blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    update public.profiles set created_at = now() - interval '10 days' where id = v_uid1;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or (
    v_err_msg not like '%permission denied for table profiles%'
    and v_err_msg is distinct from 'Insufficient privileges to modify protected profile fields.'
  ) then
    raise exception 'TEST FAILED [4i]: Expected created_at modification block, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    update public.profiles set updated_at = now() - interval '10 days' where id = v_uid1;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table profiles%' then
    raise exception 'TEST FAILED [4j]: Expected updated_at modification block, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4k. Direct profile INSERT blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    insert into public.profiles (id, email, full_name, role)
    values (gen_random_uuid(), 'fake@drngpasc.ac.in', 'Fake', 'admin');
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table profiles%' then
    raise exception 'TEST FAILED [4k]: Expected direct INSERT denial, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4l. Direct profile DELETE blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    delete from public.profiles where id = v_uid1;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table profiles%' then
    raise exception 'TEST FAILED [4l]: Expected direct DELETE denial, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4m-4n. TRUNCATE on profiles and allowed_domains blocked (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    truncate table public.profiles;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table profiles%' then
    raise exception 'TEST FAILED [4m]: Expected TRUNCATE denial on profiles, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    truncate table public.allowed_domains;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table allowed_domains%' then
    raise exception 'TEST FAILED [4n]: Expected TRUNCATE denial on allowed_domains, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4o-4q. Authenticated user cannot INSERT, UPDATE, or DELETE allowed_domains (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    insert into public.allowed_domains (domain) values ('evil.com');
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table allowed_domains%' then
    raise exception 'TEST FAILED [4o]: Expected allowed_domains INSERT denial, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    update public.allowed_domains set allow_subdomains = true where domain = 'drngpasc.ac.in';
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table allowed_domains%' then
    raise exception 'TEST FAILED [4p]: Expected allowed_domains UPDATE denial, got: %', coalesce(v_err_msg, '<none>');
  end if;

  v_failed := false;
  v_err_msg := '';
  begin
    delete from public.allowed_domains where domain = 'drngpasc.ac.in';
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for table allowed_domains%' then
    raise exception 'TEST FAILED [4q]: Expected allowed_domains DELETE denial, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 4r. Authenticated user cannot execute private Auth Hook (42501)
  v_failed := false;
  v_err_msg := '';
  begin
    perform public.before_user_created('{}'::jsonb);
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg not like '%permission denied for function before_user_created%' then
    raise exception 'TEST FAILED [4r]: Expected before_user_created execute denial, got: %', coalesce(v_err_msg, '<none>');
  end if;
end;
$$;

-- 5. Reset to postgres at TOP-LEVEL SQL and promote Student 1 to admin
reset role;
select set_config('request.jwt.claims', '', true);
select set_config('request.jwt.claim.sub', '', true);

update public.profiles
set role = 'admin'
where id = current_setting('test.uid1')::uuid;

do $$
declare
  v_role text;
begin
  select role into v_role from public.profiles where id = current_setting('test.uid1')::uuid;
  if v_role is distinct from 'admin' then
    raise exception 'TEST FAILED [5]: Expected trusted SQL Editor session to promote user to admin, got %', v_role;
  end if;
end;
$$;

-- 6. Switch at TOP-LEVEL SQL to `authenticated` as Admin (uid1) and verify admin visibility
set local role authenticated;
select set_config(
  'request.jwt.claims',
  jsonb_build_object('sub', current_setting('test.uid1'), 'role', 'authenticated')::text,
  true
);
select set_config('request.jwt.claim.sub', current_setting('test.uid1'), true);

do $$
declare
  v_count int;
begin
  if public.is_admin() is distinct from true then
    raise exception 'TEST FAILED [6a]: Expected promoted user is_admin() to return true';
  end if;

  select count(*) into v_count from public.profiles;
  if v_count is distinct from 2 then
    raise exception 'TEST FAILED [6b]: Expected admin to see both student profiles via RLS, got %', v_count;
  end if;
end;
$$;

-- 6c. Verify suspended user (with valid Google identity) loses active/admin privileges
--     while retaining intended read-only visibility of their own suspended profile row
reset role;
update public.profiles
set status = 'suspended'
where id = current_setting('test.uid1')::uuid;

set local role authenticated;
select set_config(
  'request.jwt.claims',
  jsonb_build_object('sub', current_setting('test.uid1'), 'role', 'authenticated')::text,
  true
);
select set_config('request.jwt.claim.sub', current_setting('test.uid1'), true);

do $$
declare
  v_uid1 uuid := current_setting('test.uid1')::uuid;
  v_uid2 uuid := current_setting('test.uid2')::uuid;
  v_count int;
  v_status text;
  v_updated_count int;
begin
  if public.is_active_college_user() is distinct from false then
    raise exception 'TEST FAILED [6c]: Expected suspended user is_active_college_user() to return false';
  end if;

  if public.is_admin() is distinct from false then
    raise exception 'TEST FAILED [6c]: Expected suspended admin is_admin() to return false';
  end if;

  select count(*) into v_count from public.profiles where id = v_uid2;
  if v_count is distinct from 0 then
    raise exception 'TEST FAILED [6c]: Expected suspended admin to see 0 other profiles, got %', v_count;
  end if;

  select count(*), min(status) into v_count, v_status from public.profiles where id = v_uid1;
  if v_count is distinct from 1 or v_status is distinct from 'suspended' then
    raise exception 'TEST FAILED [6c]: Expected suspended user to read own suspended profile row (count=%, status=%)', v_count, v_status;
  end if;

  update public.profiles set department = 'Blocked' where id = v_uid1;
  get diagnostics v_updated_count = row_count;
  if v_updated_count is distinct from 0 then
    raise exception 'TEST FAILED [6c]: Expected suspended user profile update to affect 0 rows, got %', v_updated_count;
  end if;
end;
$$;

-- Restore uid1 status = 'active' so Section 7c verifies active -> suspended transition
reset role;
update public.profiles
set status = 'active'
where id = current_setting('test.uid1')::uuid;

-- 7. Reset to postgres at TOP-LEVEL SQL and test auth.users UPDATE synchronization & revocation
reset role;
select set_config('request.jwt.claims', '', true);
select set_config('request.jwt.claim.sub', '', true);

do $$
declare
  v_uid1 uuid := current_setting('test.uid1')::uuid;
  v_uid2 uuid := current_setting('test.uid2')::uuid;
  v_failed boolean;
  v_err_msg text;
  v_email text;
  v_status text;
begin
  -- 7a. External email change on auth.users rejected
  v_failed := false;
  v_err_msg := '';
  begin
    update auth.users set email = 'hijacked@gmail.com' where id = v_uid2;
  exception when insufficient_privilege then
    get stacked diagnostics v_err_msg = message_text;
    v_failed := true;
  end;
  if not v_failed or v_err_msg is distinct from 'Only verified @drngpasc.ac.in college email accounts are permitted.' then
    raise exception 'TEST FAILED [7a]: Expected auth.users external email change rejection, got: %', coalesce(v_err_msg, '<none>');
  end if;

  -- 7b. Valid college email change syncs normalized email to profiles
  update auth.users set email = '  24UGCCA00999@DRNGPASC.AC.IN  ' where id = v_uid2;
  select email into v_email from public.profiles where id = v_uid2;
  if v_email is distinct from '24ugcca00999@drngpasc.ac.in' then
    raise exception 'TEST FAILED [7b]: Expected synced normalized email, got %', v_email;
  end if;

  -- 7c. Clearing email_confirmed_at suspends admin uid1
  update auth.users set email_confirmed_at = null where id = v_uid1;
  select status into v_status from public.profiles where id = v_uid1;
  if v_status is distinct from 'suspended' then
    raise exception 'TEST FAILED [7c]: Expected clearing email_confirmed_at to suspend profile, got %', v_status;
  end if;

  -- 7d. Switching provider away from Google suspends student uid2
  update auth.users
  set raw_app_meta_data = '{"provider":"email","providers":["email"]}'::jsonb
  where id = v_uid2;
  select status into v_status from public.profiles where id = v_uid2;
  if v_status is distinct from 'suspended' then
    raise exception 'TEST FAILED [7d]: Expected switching provider away from google to suspend profile, got %', v_status;
  end if;
end;
$$;

-- 8. Verify immediate access revocation for uid1 (unconfirmed) under `authenticated`
set local role authenticated;
select set_config(
  'request.jwt.claims',
  jsonb_build_object('sub', current_setting('test.uid1'), 'role', 'authenticated')::text,
  true
);
select set_config('request.jwt.claim.sub', current_setting('test.uid1'), true);

do $$
declare
  v_count int;
begin
  if public.is_current_auth_identity_valid() is distinct from false then
    raise exception 'TEST FAILED [8a]: Expected unconfirmed auth.users identity to fail live validity check';
  end if;

  if public.is_admin() is distinct from false then
    raise exception 'TEST FAILED [8b]: Expected admin authorization to be revoked after email_confirmed_at cleared';
  end if;

  select count(*) into v_count from public.profiles;
  if v_count is distinct from 0 then
    raise exception 'TEST FAILED [8c]: Expected profile RLS select to return 0 rows for invalid auth identity, got %', v_count;
  end if;
end;
$$;

-- 9. Verify immediate access revocation for uid2 (non-Google provider) under `authenticated`
reset role;
set local role authenticated;
select set_config(
  'request.jwt.claims',
  jsonb_build_object('sub', current_setting('test.uid2'), 'role', 'authenticated')::text,
  true
);
select set_config('request.jwt.claim.sub', current_setting('test.uid2'), true);

do $$
declare
  v_count int;
begin
  if public.is_current_auth_identity_valid() is distinct from false then
    raise exception 'TEST FAILED [9a]: Expected non-Google provider identity to fail live validity check';
  end if;

  if public.is_active_college_user() is distinct from false then
    raise exception 'TEST FAILED [9b]: Expected is_active_college_user() to return false after provider change';
  end if;

  select count(*) into v_count from public.profiles;
  if v_count is distinct from 0 then
    raise exception 'TEST FAILED [9c]: Expected profile RLS select to return 0 rows when Google provider is lost, got %', v_count;
  end if;
end;
$$;

reset role;
rollback;
