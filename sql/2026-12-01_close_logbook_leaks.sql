-- ============================================================
-- StripPals: close the operator logbook / photo log leaks
-- ============================================================
-- These rules let ANYONE (even signed-out visitors) read, change or
-- delete operators' notes about users and profiles, and read the photo
-- send log. Only operator-api uses these tables, with the service-role
-- key (which ignores these rules), so nothing in the apps changes.
-- Runs as one transaction. No data is changed.
-- ============================================================

begin;

drop policy if exists "Operators can manage user logbook" on public.user_logbook;
drop policy if exists "Operators can manage fictional logbook" on public.fictional_logbook;
drop policy if exists "Operators can view photo sent logs" on public.photo_sent_log;

-- Keep access rules switched on (no rules = backend only)
alter table public.user_logbook enable row level security;
alter table public.fictional_logbook enable row level security;
alter table public.photo_sent_log enable row level security;

commit;

-- ------------------------------------------------------------
-- Check: tables with access rules switched OFF entirely.
-- Any table listed here can be read AND changed by anyone with the
-- website's public key. This list should be empty.
-- ------------------------------------------------------------
select c.relname as table_without_rls
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public'
  and c.relkind = 'r'
  and not c.relrowsecurity
order by c.relname;

-- UNDO (only if something breaks):
-- create policy "Operators can manage user logbook" on public.user_logbook for all using (true);
-- create policy "Operators can manage fictional logbook" on public.fictional_logbook for all using (true);
-- create policy "Operators can view photo sent logs" on public.photo_sent_log for select using (true);
