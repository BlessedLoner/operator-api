-- ============================================================
-- StripPals: admin (partner) profile editing
-- ============================================================
-- Records which site admin created or last edited each profile.
-- Additive only.
-- ============================================================

begin;

alter table public.fictional_profiles
  add column if not exists created_by_admin uuid references auth.users(id) on delete set null,
  add column if not exists last_edited_by_admin uuid references auth.users(id) on delete set null,
  add column if not exists last_edited_at timestamptz;

commit;
