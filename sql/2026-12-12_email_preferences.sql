-- ============================================================
-- StripPals: members' email preferences
-- ============================================================
-- Adds two on/off settings to user_profiles. Both default to ON so
-- nothing changes for existing members until they choose otherwise.
-- Members can change them in Settings > Notifications, or with the
-- unsubscribe link in every email. Additive only; one transaction.
-- ============================================================

begin;

alter table public.user_profiles
  add column if not exists email_new_messages boolean not null default true,
  add column if not exists email_new_likes boolean not null default true;

commit;
