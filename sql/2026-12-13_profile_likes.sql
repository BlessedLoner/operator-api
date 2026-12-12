-- ============================================================
-- StripPals: profiles liking members
-- ============================================================
-- profile_likes: a profile (fictional_profiles) liked a member
-- (user_profiles). Created by an outreach operator or a site admin.
-- Members see them as a badge on the site; members who are away get
-- an email (if they allow like emails).
-- user_profiles.last_active_at: updated by the site about once a
-- minute while a member has it open, so we know who is "on the site".
-- Additive only. Only the backend (service role) can use the table.
-- ============================================================

begin;

alter table public.user_profiles
  add column if not exists last_active_at timestamptz;

create table if not exists public.profile_likes (
  id                   uuid primary key default gen_random_uuid(),
  fictional_profile_id uuid not null references public.fictional_profiles(id) on delete cascade,
  user_profile_id      uuid not null references public.user_profiles(id) on delete cascade,
  liked_by_operator    uuid references public.operator_accounts(id) on delete set null,
  liked_by_admin       uuid references public.user_profiles(id) on delete set null,
  created_at           timestamptz not null default now(),
  seen_at              timestamptz,
  emailed_at           timestamptz,
  unique (fictional_profile_id, user_profile_id)
);

create index if not exists profile_likes_member_idx
  on public.profile_likes (user_profile_id, created_at desc);

alter table public.profile_likes enable row level security;
revoke all on public.profile_likes from anon, authenticated;

commit;
