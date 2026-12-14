-- ============================================================
-- StripPals: one-time repair of stuck queue entries
-- ============================================================
-- An old bug left some waiting messages flagged as "held", so they were
-- never handed to an operator. This:
--   1. puts back in the queue the ones whose member message is still
--      unanswered (unread), and
--   2. closes the ones whose message was already answered.
-- Conversations an operator is holding right now are left alone.
-- Safe to run more than once.
-- ============================================================

-- Look first (optional): how many of each?
-- select
--   count(*) filter (where m.is_read = false) as to_put_back,
--   count(*) filter (where m.is_read is distinct from false) as to_close
-- from public.message_queue q
-- left join public.messages m on m.id = q.message_id
-- where q.status = 'pending' and q.conversation_assigned = true
--   and not exists (select 1 from public.message_queue a
--                   where a.conversation_id = q.conversation_id and a.status = 'assigned');

begin;

update public.message_queue q
set conversation_assigned = false
where q.status = 'pending'
  and q.conversation_assigned = true
  and not exists (select 1 from public.message_queue a
                  where a.conversation_id = q.conversation_id and a.status = 'assigned')
  and exists (select 1 from public.messages m
              where m.id = q.message_id and m.is_read = false);

update public.message_queue q
set status = 'completed', conversation_assigned = false
where q.status = 'pending'
  and q.conversation_assigned = true
  and not exists (select 1 from public.message_queue a
                  where a.conversation_id = q.conversation_id and a.status = 'assigned');

commit;
