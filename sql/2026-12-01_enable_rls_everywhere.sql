-- ============================================================
-- StripPals: switch on access rules (RLS) for every open table
-- ============================================================
-- 24 tables had RLS switched OFF, so anyone with the website's public
-- key could read, change or delete their rows (staff password hashes,
-- package prices, reports, likes, private photos, queues...).
--
-- After this script:
--   * Everyone can READ: credit_packages, states, cities, state_neighbors
--   * Signed-in users can read/write only THEIR OWN rows in: likes,
--     blocked_profiles, conversation_reads, user_gallery_photos,
--     poke_queue; and file/read their own reports
--   * Site admins (user_profiles.role = 'admin') can manage private
--     photos, state neighbours, blocked profiles and read likes
--   * Every other table: backend (service role) only
-- The backend (operator-api) uses the service-role key, which ignores
-- these rules, so the operator and manager apps keep working.
-- No data is changed. Runs as one transaction. Undo at the bottom.
-- ============================================================

begin;

-- ---------- helpers used by the rules ----------
create or replace function public.current_profile_id()
returns uuid
language sql
stable
security definer
set search_path = public
as $$
  select id from public.user_profiles where user_id = auth.uid() limit 1
$$;

create or replace function public.is_site_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.user_profiles
    where user_id = auth.uid() and role = 'admin'
  )
$$;

revoke all on function public.current_profile_id() from public;
revoke all on function public.is_site_admin() from public;
grant execute on function public.current_profile_id() to anon, authenticated, service_role;
grant execute on function public.is_site_admin() to anon, authenticated, service_role;

-- ---------- switch RLS on everywhere ----------
alter table public.blocked_fictional_log    enable row level security;
alter table public.blocked_profiles         enable row level security;
alter table public.cities                   enable row level security;
alter table public.conversation_assignments enable row level security;
alter table public.conversation_reads       enable row level security;
alter table public.credit_packages          enable row level security;
alter table public.fictional_private_photos enable row level security;
alter table public.flagged_messages         enable row level security;
alter table public.likes                    enable row level security;
alter table public.managers                 enable row level security;
alter table public.message_queue            enable row level security;
alter table public.operator_accounts        enable row level security;
alter table public.operator_actions         enable row level security;
alter table public.operator_sessions        enable row level security;
alter table public.operator_violations      enable row level security;
alter table public.outreach_daily_limits    enable row level security;
alter table public.outreach_history         enable row level security;
alter table public.poke_queue               enable row level security;
alter table public.reported_messages_log    enable row level security;
alter table public.reports                  enable row level security;
alter table public.state_neighbors          enable row level security;
alter table public.states                   enable row level security;
alter table public.stopped_queue            enable row level security;
alter table public.user_gallery_photos      enable row level security;

-- ---------- public read-only reference data ----------
drop policy if exists "Anyone can read credit packages" on public.credit_packages;
create policy "Anyone can read credit packages" on public.credit_packages
  for select using (true);

drop policy if exists "Anyone can read states" on public.states;
create policy "Anyone can read states" on public.states
  for select using (true);

drop policy if exists "Anyone can read cities" on public.cities;
create policy "Anyone can read cities" on public.cities
  for select using (true);

drop policy if exists "Anyone can read state neighbors" on public.state_neighbors;
create policy "Anyone can read state neighbors" on public.state_neighbors
  for select using (true);

drop policy if exists "Admins manage state neighbors" on public.state_neighbors;
create policy "Admins manage state neighbors" on public.state_neighbors
  for all using (public.is_site_admin()) with check (public.is_site_admin());

-- ---------- users' own rows ----------
drop policy if exists "Users manage own likes" on public.likes;
create policy "Users manage own likes" on public.likes
  for all to authenticated
  using (user_id = public.current_profile_id())
  with check (user_id = public.current_profile_id());

drop policy if exists "Admins read likes" on public.likes;
create policy "Admins read likes" on public.likes
  for select using (public.is_site_admin());

drop policy if exists "Users manage own blocks" on public.blocked_profiles;
create policy "Users manage own blocks" on public.blocked_profiles
  for all to authenticated
  using (user_profile_id = public.current_profile_id())
  with check (user_profile_id = public.current_profile_id());

drop policy if exists "Admins manage blocks" on public.blocked_profiles;
create policy "Admins manage blocks" on public.blocked_profiles
  for all using (public.is_site_admin()) with check (public.is_site_admin());

drop policy if exists "Users manage own read markers" on public.conversation_reads;
create policy "Users manage own read markers" on public.conversation_reads
  for all to authenticated
  using (user_id = public.current_profile_id())
  with check (user_id = public.current_profile_id());

drop policy if exists "Users manage own gallery" on public.user_gallery_photos;
create policy "Users manage own gallery" on public.user_gallery_photos
  for all to authenticated
  using (user_profile_id = public.current_profile_id())
  with check (user_profile_id = public.current_profile_id());

-- Liking a profile adds/updates the user's own poke_queue entry
drop policy if exists "Users manage own poke entry" on public.poke_queue;
create policy "Users manage own poke entry" on public.poke_queue
  for all to authenticated
  using (user_profile_id = public.current_profile_id())
  with check (user_profile_id = public.current_profile_id());

drop policy if exists "Users file own reports" on public.reports;
create policy "Users file own reports" on public.reports
  for insert to authenticated
  with check (reporter_profile_id = public.current_profile_id());

drop policy if exists "Users read own reports" on public.reports;
create policy "Users read own reports" on public.reports
  for select to authenticated
  using (reporter_profile_id = public.current_profile_id());

-- ---------- admin-only ----------
drop policy if exists "Admins manage private photos" on public.fictional_private_photos;
create policy "Admins manage private photos" on public.fictional_private_photos
  for all using (public.is_site_admin()) with check (public.is_site_admin());

-- All other tables listed above: no rules = backend (service role) only.

commit;

-- ------------------------------------------------------------
-- Check 1: tables still without RLS (should be empty)
-- ------------------------------------------------------------
select c.relname as table_without_rls
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind = 'r' and not c.relrowsecurity
order by c.relname;

-- ============================================================
-- UNDO for one table if something breaks (replace TABLE_NAME):
--   alter table public.TABLE_NAME disable row level security;
-- ============================================================
