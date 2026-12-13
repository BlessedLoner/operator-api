-- ============================================================
-- StripPals: live activity for the owner dashboard
-- ============================================================
-- Adds "last seen" for manager-app accounts and indexes for the
-- online-now / active-today counts. Additive only.
-- ============================================================

begin;

alter table public.managers
  add column if not exists last_seen_at timestamptz;

alter table public.operator_accounts
  add column if not exists last_seen_at timestamptz;

create index if not exists user_profiles_last_active_idx
  on public.user_profiles (last_active_at);
create index if not exists operator_accounts_last_seen_idx
  on public.operator_accounts (last_seen_at);
create index if not exists managers_last_seen_idx
  on public.managers (last_seen_at);

commit;
