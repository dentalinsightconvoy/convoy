-- Dental Insight: Supabase setup
-- Run this whole file once in Supabase: SQL Editor > New query > paste > Run.
-- Afterwards, in Authentication > Providers > Email, switch "Confirm email" off
-- if you want people to sign in straight after requesting access.

-- 1. Tables ---------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  full_name text,
  requested_role text,
  role text not null default 'pending'
    check (role in ('pending','undergraduate','intern','supervisor','researcher','administrator')),
  created_at timestamptz not null default now()
);

create table if not exists public.patients (
  id text primary key,
  convoy text,
  research_consent boolean not null default false,
  avoid int,
  band text,
  data jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.identities (
  id text primary key references public.patients(id) on delete cascade,
  name text,
  phone text
);

-- 2. Role helper ------------------------------------------------------------
create or replace function public.my_role()
returns text language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid()
$$;

-- 3. New accounts: the very first account becomes the supervisor, so sign up
--    yourself FIRST, before sharing the link;
--    everyone after that waits as 'pending' until a supervisor approves them.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  perform pg_advisory_xact_lock(7101); -- two simultaneous first sign-ups cannot both become supervisor
  insert into public.profiles (id, email, full_name, requested_role, role)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'full_name', ''),
    new.raw_user_meta_data->>'requested_role',
    case when not exists (select 1 from public.profiles) then 'supervisor' else 'pending' end
  );
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 4. Row level security ------------------------------------------------------
alter table public.profiles   enable row level security;
alter table public.patients   enable row level security;
alter table public.identities enable row level security;

-- profiles: you see your own row; supervisors and administrators see and edit everyone
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select to authenticated
  using (id = auth.uid() or public.my_role() in ('supervisor','administrator'));
drop policy if exists profiles_update on public.profiles;
create policy profiles_update on public.profiles for update to authenticated
  using (public.my_role() in ('supervisor','administrator'))
  with check (public.my_role() in ('supervisor','administrator'));
drop policy if exists profiles_delete on public.profiles;
create policy profiles_delete on public.profiles for delete to authenticated
  using (public.my_role() = 'supervisor');

-- patients: students and supervisors read and write; administrators read;
-- researchers read only patients who gave research consent; only supervisors delete
drop policy if exists patients_select on public.patients;
create policy patients_select on public.patients for select to authenticated
  using (
    public.my_role() in ('supervisor','administrator','intern','undergraduate')
    or (public.my_role() = 'researcher' and research_consent)
  );
drop policy if exists patients_insert on public.patients;
create policy patients_insert on public.patients for insert to authenticated
  with check (public.my_role() in ('supervisor','intern','undergraduate'));
drop policy if exists patients_update on public.patients;
create policy patients_update on public.patients for update to authenticated
  using (public.my_role() in ('supervisor','intern','undergraduate'))
  with check (public.my_role() in ('supervisor','intern','undergraduate'));
drop policy if exists patients_delete on public.patients;
create policy patients_delete on public.patients for delete to authenticated
  using (public.my_role() = 'supervisor');

-- identities (names and phones): never visible to administrators or researchers
drop policy if exists identities_select on public.identities;
create policy identities_select on public.identities for select to authenticated
  using (public.my_role() in ('supervisor','intern','undergraduate'));
drop policy if exists identities_insert on public.identities;
create policy identities_insert on public.identities for insert to authenticated
  with check (public.my_role() in ('supervisor','intern','undergraduate'));
drop policy if exists identities_update on public.identities;
create policy identities_update on public.identities for update to authenticated
  using (public.my_role() in ('supervisor','intern','undergraduate'))
  with check (public.my_role() in ('supervisor','intern','undergraduate'));
drop policy if exists identities_delete on public.identities;
create policy identities_delete on public.identities for delete to authenticated
  using (public.my_role() = 'supervisor');

-- 5. Private storage for clinical photographs and radiographs ----------------
insert into storage.buckets (id, name, public)
values ('clinical-images', 'clinical-images', false)
on conflict (id) do nothing;

drop policy if exists images_select on storage.objects;
create policy images_select on storage.objects for select to authenticated
  using (bucket_id = 'clinical-images' and public.my_role() in ('supervisor','intern','undergraduate'));
drop policy if exists images_insert on storage.objects;
create policy images_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'clinical-images' and public.my_role() in ('supervisor','intern','undergraduate'));
drop policy if exists images_delete on storage.objects;
create policy images_delete on storage.objects for delete to authenticated
  using (bucket_id = 'clinical-images' and public.my_role() in ('supervisor','intern','undergraduate'));

-- 6. Role-change guard ---------------------------------------------------------
-- Nobody can change their own role. Administrators cannot grant or touch the
-- supervisor and administrator roles. Only supervisors can.
create or replace function public.guard_profile_update()
returns trigger language plpgsql security definer set search_path = public as $$
declare me text := public.my_role();
begin
  if auth.uid() is null then return new; end if;  -- SQL editor or service role
  if new.id <> old.id or new.email is distinct from old.email then
    raise exception 'id and email cannot be changed here';
  end if;
  if new.role is distinct from old.role then
    if old.id = auth.uid() then raise exception 'You cannot change your own role'; end if;
    if me = 'administrator' and (old.role in ('supervisor','administrator') or new.role in ('supervisor','administrator')) then
      raise exception 'Only a supervisor can grant or change supervisor and administrator roles';
    end if;
  end if;
  return new;
end $$;
drop trigger if exists guard_profile_update on public.profiles;
create trigger guard_profile_update before update on public.profiles
  for each row execute function public.guard_profile_update();

-- 7. Activity log (append only) ------------------------------------------------
create table if not exists public.audit_log (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  user_id uuid not null,
  email text,
  role text,
  action text not null
);
alter table public.audit_log enable row level security;

-- Email and role are filled in by the database, so they cannot be faked.
create or replace function public.audit_fill()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  select email, role into new.email, new.role from public.profiles where id = new.user_id;
  return new;
end $$;
drop trigger if exists audit_fill on public.audit_log;
create trigger audit_fill before insert on public.audit_log
  for each row execute function public.audit_fill();

drop policy if exists audit_insert on public.audit_log;
create policy audit_insert on public.audit_log for insert to authenticated
  with check (user_id = auth.uid() and public.my_role() in ('supervisor','administrator','intern','undergraduate','researcher'));
drop policy if exists audit_select on public.audit_log;
create policy audit_select on public.audit_log for select to authenticated
  using (public.my_role() in ('supervisor','administrator'));
-- No update or delete policies: nobody can edit or erase the log from the app.
