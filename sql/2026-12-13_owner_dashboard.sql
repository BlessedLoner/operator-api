-- ============================================================
-- StripPals: Owner dashboard
-- ============================================================
-- 1. New manager role "owner" (above supervisor).
-- 2. queue_control_log: history of queue pauses/resumes.
-- 3. Read-only summary functions for the owner dashboard. Only the
--    backend (service role) may run them.
-- Additive only; no data is changed. One transaction.
-- ============================================================

begin;

-- ---------- 1. Owner role ----------
alter table public.managers drop constraint if exists managers_role_check;
alter table public.managers
  add constraint managers_role_check
  check (role in ('owner', 'supervisor', 'admin', 'manager', 'viewer')) not valid;

-- Operator "last seen" (the operator heartbeat already writes this column)
alter table public.operator_accounts
  add column if not exists last_seen_at timestamptz;

-- ---------- 2. Queue pause history ----------
create table if not exists public.queue_control_log (
  id         uuid primary key default gen_random_uuid(),
  scope      text not null,
  paused     boolean not null,
  message    text,
  manager_id uuid references public.managers(id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists queue_control_log_created_idx
  on public.queue_control_log (created_at desc);
alter table public.queue_control_log enable row level security;
revoke all on public.queue_control_log from anon, authenticated;

-- Speed up the staff-work and spending summaries. (Building these may
-- briefly hold up new messages on a very large table; run at a quiet time.)
create index if not exists messages_created_sender_idx
  on public.messages (created_at, sender_type);
create index if not exists messages_operator_created_idx
  on public.messages (operator_id, created_at)
  where operator_id is not null;

-- ---------- 3. Summary functions ----------

-- Sales and credits between two times
create or replace function public.owner_sales_summary(p_from timestamptz, p_to timestamptz)
returns jsonb
language sql
stable
set search_path = public
as $$
  with pt as (
    select * from payment_transactions
    where created_at >= p_from and created_at < p_to
  ),
  ok as (select * from pt where status = 'success')
  select jsonb_build_object(
    'by_status', coalesce((
      select jsonb_agg(jsonb_build_object('status', status, 'count', n, 'amount_subunit', amt))
      from (select status, count(*) n, coalesce(sum(amount_subunit), 0) amt from pt group by status) s
    ), '[]'::jsonb),
    'revenue', coalesce((
      select jsonb_agg(jsonb_build_object('currency', currency, 'amount_subunit', amt, 'count', n))
      from (select currency, sum(amount_subunit) amt, count(*) n from ok group by currency) c
    ), '[]'::jsonb),
    'daily', coalesce((
      select jsonb_agg(jsonb_build_object('day', d, 'amount_subunit', amt, 'count', n, 'credits', cr) order by d)
      from (
        select to_char(date_trunc('day', created_at at time zone 'UTC'), 'YYYY-MM-DD') d,
               sum(amount_subunit) amt, count(*) n, sum(total_credits) cr
        from ok group by 1
      ) x
    ), '[]'::jsonb),
    'by_package', coalesce((
      select jsonb_agg(jsonb_build_object('package_id', package_id, 'name', name,
                                          'count', n, 'amount_subunit', amt, 'credits', cr) order by amt desc)
      from (
        select ok.package_id, cp.name, count(*) n, sum(ok.amount_subunit) amt, sum(ok.total_credits) cr
        from ok left join credit_packages cp on cp.id = ok.package_id
        group by ok.package_id, cp.name
      ) p
    ), '[]'::jsonb),
    'by_provider', coalesce((
      select jsonb_agg(jsonb_build_object('provider', provider, 'count', n, 'amount_subunit', amt))
      from (select provider, count(*) n, sum(amount_subunit) amt from ok group by provider) v
    ), '[]'::jsonb),
    'buyers', (select count(distinct user_profile_id) from ok),
    'repeat_buyers', (
      select count(*) from (select user_profile_id from ok group by 1 having count(*) > 1) r
    ),
    'credits_bought', (select coalesce(sum(total_credits), 0) from ok),
    'credits_spent', (
      select coalesce(sum(credit_cost), 0) from messages
      where sender_type = 'real_user' and created_at >= p_from and created_at < p_to
    ),
    'credits_held_now', (select coalesce(sum(balance), 0) from credits),
    'paying_members_ever', (
      select count(distinct user_profile_id) from payment_transactions where status = 'success'
    )
  );
$$;

-- Members: totals, activity, sign-ups and conversion
create or replace function public.owner_member_summary(p_from timestamptz, p_to timestamptz)
returns jsonb
language sql
stable
set search_path = public
as $$
  with newm as (
    select id, country, created_at from user_profiles
    where created_at >= p_from and created_at < p_to
  )
  select jsonb_build_object(
    'total_members', (select count(*) from user_profiles),
    'online_now', (select count(*) from user_profiles where last_active_at > now() - interval '5 minutes'),
    'active_today', (select count(*) from user_profiles where last_active_at >= date_trunc('day', now())),
    'active_7d', (select count(*) from user_profiles where last_active_at > now() - interval '7 days'),
    'active_30d', (select count(*) from user_profiles where last_active_at > now() - interval '30 days'),
    'new_members', (select count(*) from newm),
    'new_members_who_paid', (
      select count(distinct n.id) from newm n
      join payment_transactions p on p.user_profile_id = n.id and p.status = 'success'
    ),
    'daily_signups', coalesce((
      select jsonb_agg(jsonb_build_object('day', d, 'count', c) order by d)
      from (
        select to_char(date_trunc('day', created_at at time zone 'UTC'), 'YYYY-MM-DD') d, count(*) c
        from newm group by 1
      ) x
    ), '[]'::jsonb),
    'by_country', coalesce((
      select jsonb_agg(jsonb_build_object('country', country, 'total', total, 'new', nw) order by total desc)
      from (
        select coalesce(u.country, 'Unknown') country, count(*) total,
               count(*) filter (where u.created_at >= p_from and u.created_at < p_to) nw
        from user_profiles u group by 1
      ) c
    ), '[]'::jsonb)
  );
$$;

-- Staff work: every operator and every manager-level account
create or replace function public.owner_staff_summary(p_from timestamptz, p_to timestamptz)
returns jsonb
language sql
stable
set search_path = public
as $$
  select jsonb_build_object(
    'operators', coalesce((
      select jsonb_agg(row_to_json(o) order by o.messages_sent desc, o.username)
      from (
        select a.id, a.username, a.full_name, a.operator_type, a.is_active, a.last_seen_at,
          (select count(*) from messages m
            where m.operator_id = a.id and m.sender_type = 'fictional'
              and m.created_at >= p_from and m.created_at < p_to) messages_sent,
          (select count(distinct m.conversation_id) from messages m
            where m.operator_id = a.id and m.sender_type = 'fictional'
              and m.created_at >= p_from and m.created_at < p_to) conversations_handled,
          (select count(*) from profile_likes l
            where l.liked_by_operator = a.id
              and l.created_at >= p_from and l.created_at < p_to) likes_given,
          (select count(*) from profile_drafts d
            where d.creator_id = a.id
              and d.submitted_at >= p_from and d.submitted_at < p_to) profiles_submitted,
          (select count(*) from profile_drafts d
            where d.creator_id = a.id and d.status = 'approved'
              and d.reviewed_at >= p_from and d.reviewed_at < p_to) profiles_approved,
          (select count(*) from profile_drafts d
            where d.creator_id = a.id and d.status = 'rejected'
              and d.reviewed_at >= p_from and d.reviewed_at < p_to) profiles_rejected
        from operator_accounts a
      ) o
    ), '[]'::jsonb),
    'managers', coalesce((
      select jsonb_agg(row_to_json(g) order by g.role, g.username)
      from (
        select mg.id, mg.username, mg.full_name, mg.role, mg.is_active,
          (select count(*) from profile_drafts d
            where d.reviewed_by = mg.id and d.status = 'approved'
              and d.reviewed_at >= p_from and d.reviewed_at < p_to) profiles_approved,
          (select count(*) from profile_drafts d
            where d.reviewed_by = mg.id and d.status = 'rejected'
              and d.reviewed_at >= p_from and d.reviewed_at < p_to) profiles_rejected,
          (select count(*) from staff_messages s
            where s.sender_manager_id = mg.id and s.kind = 'message'
              and s.created_at >= p_from and s.created_at < p_to) chat_messages,
          (select count(*) from staff_messages s
            where s.sender_manager_id = mg.id and s.kind = 'report'
              and s.created_at >= p_from and s.created_at < p_to) reports_sent,
          (select count(*) from queue_control_log q
            where q.manager_id = mg.id
              and q.created_at >= p_from and q.created_at < p_to) queue_actions
        from managers mg
      ) g
    ), '[]'::jsonb)
  );
$$;

revoke all on function public.owner_sales_summary(timestamptz, timestamptz) from public, anon, authenticated;
revoke all on function public.owner_member_summary(timestamptz, timestamptz) from public, anon, authenticated;
revoke all on function public.owner_staff_summary(timestamptz, timestamptz) from public, anon, authenticated;
grant execute on function public.owner_sales_summary(timestamptz, timestamptz) to service_role;
grant execute on function public.owner_member_summary(timestamptz, timestamptz) to service_role;
grant execute on function public.owner_staff_summary(timestamptz, timestamptz) to service_role;

commit;

-- ------------------------------------------------------------
-- AFTER running the above: make your own account the owner
-- (use the email you sign in to the manager app with):
--
--   update public.managers set role = 'owner'
--   where email = 'you@example.com';
-- ------------------------------------------------------------
