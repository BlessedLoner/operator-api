-- ============================================================
-- StripPals: Profile Studio (profile creators + supervisor approval)
-- ============================================================
-- 1. New operator type "creator" and new manager role "supervisor".
-- 2. profile_drafts: profiles waiting for approval. Nothing reaches
--    fictional_profiles (the live site) until a supervisor approves.
-- 3. Extra profile fields that members have but profiles lacked,
--    plus who created / approved each profile.
-- Additive only: no data is deleted or changed. One transaction.
-- Only the backend (service role) can read or write drafts.
-- ============================================================

begin;

-- ---------- 1. Allow the new operator type and manager role ----------
-- Drops any CHECK constraint on these two columns and re-adds one that
-- includes the new values. NOT VALID = existing rows aren't re-checked.
do $$
declare c record;
begin
  for c in
    select con.conname
    from pg_constraint con
    join pg_attribute att
      on att.attrelid = con.conrelid and att.attnum = any (con.conkey)
    where con.conrelid = 'public.operator_accounts'::regclass
      and con.contype = 'c' and att.attname = 'operator_type'
  loop
    execute format('alter table public.operator_accounts drop constraint %I', c.conname);
  end loop;

  for c in
    select con.conname
    from pg_constraint con
    join pg_attribute att
      on att.attrelid = con.conrelid and att.attnum = any (con.conkey)
    where con.conrelid = 'public.managers'::regclass
      and con.contype = 'c' and att.attname = 'role'
  loop
    execute format('alter table public.managers drop constraint %I', c.conname);
  end loop;
end $$;

alter table public.operator_accounts
  add constraint operator_accounts_operator_type_check
  check (operator_type in ('regular', 'outreach', 'stopped', 'poke', 'creator')) not valid;

alter table public.managers
  add constraint managers_role_check
  check (role in ('supervisor', 'admin', 'manager', 'viewer')) not valid;

-- ---------- 2. Extra profile fields ----------
alter table public.fictional_profiles
  add column if not exists marital_status     text,
  add column if not exists transportation     text,
  add column if not exists looking_for        text,
  add column if not exists looking_min_age    integer,
  add column if not exists looking_max_age    integer,
  add column if not exists relationship_goals text[],
  add column if not exists created_by_operator uuid references public.operator_accounts(id) on delete set null,
  add column if not exists approved_by_manager uuid references public.managers(id) on delete set null,
  add column if not exists approved_at        timestamptz;

-- ---------- 3. Drafts waiting for approval ----------
create table if not exists public.profile_drafts (
  id                  uuid primary key default gen_random_uuid(),
  creator_id          uuid not null references public.operator_accounts(id) on delete cascade,
  status              text not null default 'pending'
                        check (status in ('pending', 'rejected', 'approved')),
  display_name        text not null,
  data                jsonb not null default '{}'::jsonb,
  private_photos      jsonb not null default '[]'::jsonb,
  review_note         text,
  reviewed_by         uuid references public.managers(id) on delete set null,
  reviewed_at         timestamptz,
  approved_profile_id uuid references public.fictional_profiles(id) on delete set null,
  revision            integer not null default 1,
  submitted_at        timestamptz not null default now(),
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now()
);

create index if not exists profile_drafts_status_idx
  on public.profile_drafts (status, submitted_at);
create index if not exists profile_drafts_creator_idx
  on public.profile_drafts (creator_id, updated_at desc);

-- Two open drafts can't share a username (case-insensitive).
-- The API also checks live profiles before saving or approving.
create unique index if not exists profile_drafts_open_name_uniq
  on public.profile_drafts (lower(display_name))
  where status in ('pending', 'rejected');

alter table public.profile_drafts enable row level security;
revoke all on public.profile_drafts from anon, authenticated;

commit;

-- ------------------------------------------------------------
-- AFTER running the above: make your own manager account a supervisor
-- (replace the email with the one you sign in to the manager app with):
--
--   update public.managers set role = 'supervisor'
--   where email = 'you@example.com';
-- ------------------------------------------------------------
