-- ============================================================
-- StripPals: close data leaks and admin self-promotion
-- ============================================================
-- 1. Removes "true" read rules that let ANYONE (even signed-out visitors)
--    read every message, conversation, user profile and private photo.
--    Users keep reading their OWN messages, conversations and profile.
-- 2. Private photos: only admins (and the backend) can read them.
-- 3. Users can no longer change their own `role` (e.g. to 'admin'),
--    and can't sign up with a role other than 'user'.
-- 4. Unused leftover functions can no longer be called by visitors.
--
-- Nothing is deleted except these rules; no data changes.
-- Runs as one transaction: if any line fails, nothing is applied.
-- Undo section at the bottom.
-- ============================================================

begin;

-- 1. Open read rules ----------------------------------------------
drop policy if exists "operator_read_all_messages" on public.messages;
drop policy if exists "realtime_debug_messages" on public.messages;
drop policy if exists "TEMP read all conversations" on public.conversations;
drop policy if exists "Allow limited profile reads" on public.user_profiles;
drop policy if exists "Allow reading user_profiles for joins" on public.user_profiles;

-- 2. Private photos: admins only --------------------------------
drop policy if exists "Operators can view private photos" on public.fictional_private_photos;
create policy "Admins can view private photos"
  on public.fictional_private_photos
  for select
  using (
    exists (
      select 1 from public.user_profiles
      where user_profiles.user_id = auth.uid()
        and user_profiles.role = 'admin'
    )
  );

-- 3. Users can't give themselves a role -------------------------
create or replace function public.protect_user_profile_role()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  -- The backend (service role) and the SQL editor may change roles.
  if coalesce(auth.role(), '') = 'service_role'
     or current_user in ('postgres', 'supabase_admin') then
    return new;
  end if;

  if tg_op = 'INSERT' then
    if new.role is not null and new.role <> 'user' then
      raise exception 'Not allowed to set role';
    end if;
  elsif new.role is distinct from old.role then
    raise exception 'Not allowed to change role';
  end if;

  return new;
end;
$$;

drop trigger if exists protect_user_profile_role on public.user_profiles;
create trigger protect_user_profile_role
  before insert or update on public.user_profiles
  for each row execute function public.protect_user_profile_role();

-- 4. Leftover functions: backend only ---------------------------
revoke execute on function public.operator_login(text, text) from public, anon, authenticated;
revoke execute on function public.debug_backend_identity() from public, anon, authenticated;
revoke execute on function public.create_conversation(uuid) from public, anon, authenticated;
revoke execute on function public.get_or_create_conversation(uuid) from public, anon, authenticated;
grant execute on function public.operator_login(text, text) to service_role;
grant execute on function public.debug_backend_identity() to service_role;
grant execute on function public.create_conversation(uuid) to service_role;
grant execute on function public.get_or_create_conversation(uuid) to service_role;

commit;

-- ------------------------------------------------------------
-- Check: rules that still let anyone read a whole table.
-- Only fictional_profiles ("Public can view profiles") should remain.
-- ------------------------------------------------------------
select tablename, policyname, cmd
from pg_policies
where schemaname = 'public' and cmd in ('SELECT', 'ALL') and qual = 'true'
order by tablename;

-- ============================================================
-- UNDO (only if something breaks; run these lines on their own)
-- ============================================================
-- create policy "operator_read_all_messages" on public.messages for select using (true);
-- create policy "realtime_debug_messages" on public.messages for select using (true);
-- create policy "TEMP read all conversations" on public.conversations for select using (true);
-- create policy "Allow limited profile reads" on public.user_profiles for select using (true);
-- create policy "Allow reading user_profiles for joins" on public.user_profiles for select using (true);
-- drop policy "Admins can view private photos" on public.fictional_private_photos;
-- create policy "Operators can view private photos" on public.fictional_private_photos for select using (true);
-- drop trigger protect_user_profile_role on public.user_profiles;
