-- ============================================================
-- StripPals: stop users calling credit functions directly
-- ============================================================
-- add_credits() and send_user_message() are SECURITY DEFINER (they run
-- with full rights) and don't check who is calling. Postgres lets
-- everyone execute new functions by default, so a signed-in user could
-- call supabase.rpc('add_credits', ...) from the browser and give
-- themselves credits.
--
-- After this script only the backend (service role) can call them.
-- grant_payment_credits() still works: it calls add_credits() with its
-- own owner's rights. Nothing is deleted or changed otherwise.
-- ============================================================

begin;

revoke execute on function public.add_credits(uuid, integer)
  from public, anon, authenticated;
grant execute on function public.add_credits(uuid, integer)
  to service_role;

-- Not used by the website (its only call is commented out)
revoke execute on function public.send_user_message(uuid, text)
  from public, anon, authenticated;
grant execute on function public.send_user_message(uuid, text)
  to service_role;

commit;

-- ------------------------------------------------------------
-- Check: every SECURITY DEFINER function a website visitor can call.
-- After running the script above, add_credits, send_user_message and
-- grant_payment_credits should NOT appear here. send_message_with_credits
-- is expected (it checks auth.uid() itself).
-- ------------------------------------------------------------
select p.proname as function_name,
       pg_get_function_identity_arguments(p.oid) as arguments,
       has_function_privilege('anon', p.oid, 'execute') as anon_can_call,
       has_function_privilege('authenticated', p.oid, 'execute') as users_can_call
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.prosecdef
  and (has_function_privilege('anon', p.oid, 'execute')
       or has_function_privilege('authenticated', p.oid, 'execute'))
order by p.proname;
