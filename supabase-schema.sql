-- Dental Insight database setup. Run once in a NEW Supabase project: SQL Editor > New query > paste > Run.

-- 1. Roles: one row per user (lowercase role names)
create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  role text not null check (role in ('administrator','supervisor','coordinator','researcher'))
);
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as
$$ select role from public.profiles where id = auth.uid() $$;

-- 2. Clinical records (no names or phones in here)
create table public.patients (
  id text primary key,
  convoy text,
  research_consent boolean default false,
  avoid numeric,
  band text,
  data jsonb not null,
  updated_at timestamptz default now(),
  updated_by uuid default auth.uid()
);

-- 3. Restricted identity table: names, phones, medications/allergies
create table public.identities (
  id text primary key references public.patients on delete cascade,
  name text, phone text, drugs text
);

-- 4. Photos and radiographs (files live in Storage, this table lists them)
create table public.images (
  id uuid primary key default gen_random_uuid(),
  patient_id text not null references public.patients on delete cascade,
  type text not null check (type in ('photo','pano')),
  name text,
  taken_on date,
  path text unique not null,
  created_by uuid default auth.uid(),
  created_at timestamptz default now()
);

-- 5. Row-level security
alter table public.profiles   enable row level security;
alter table public.patients   enable row level security;
alter table public.identities enable row level security;
alter table public.images     enable row level security;

create policy "own profile" on public.profiles for select to authenticated
  using (id = auth.uid() or my_role() in ('supervisor','administrator'));

create policy "read records" on public.patients for select to authenticated
  using (my_role() is not null);
create policy "add records" on public.patients for insert to authenticated
  with check (my_role() in ('supervisor','coordinator'));
create policy "edit records" on public.patients for update to authenticated
  using (my_role() in ('supervisor','coordinator'));
create policy "delete records" on public.patients for delete to authenticated
  using (my_role() = 'supervisor');

create policy "read identities" on public.identities for select to authenticated
  using (my_role() in ('supervisor','coordinator'));
create policy "add identities" on public.identities for insert to authenticated
  with check (my_role() in ('supervisor','coordinator'));
create policy "edit identities" on public.identities for update to authenticated
  using (my_role() in ('supervisor','coordinator'));

create policy "read images" on public.images for select to authenticated
  using (my_role() in ('supervisor','coordinator'));
create policy "add images" on public.images for insert to authenticated
  with check (my_role() in ('supervisor','coordinator'));
create policy "delete images" on public.images for delete to authenticated
  using (my_role() = 'supervisor');

-- 6. Private storage bucket for image files
insert into storage.buckets (id, name, public)
values ('patient-images', 'patient-images', false) on conflict do nothing;

create policy "read image files" on storage.objects for select to authenticated
  using (bucket_id = 'patient-images' and my_role() in ('supervisor','coordinator'));
create policy "upload image files" on storage.objects for insert to authenticated
  with check (bucket_id = 'patient-images' and my_role() in ('supervisor','coordinator'));
create policy "delete image files" on storage.objects for delete to authenticated
  using (bucket_id = 'patient-images' and my_role() = 'supervisor');

-- 7. Give someone a role after inviting them under Authentication > Users:
-- insert into public.profiles (id, role)
--   select id, 'supervisor' from auth.users where email = 'name@example.com';
