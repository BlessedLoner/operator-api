-- ============================================================
-- StripPals: operators can report a fellow operator's message
-- ============================================================
-- New table only (additive). Rows are written and read by operator-api
-- with the service-role key; RLS is on with no rules, so browsers can't
-- read or write it directly. Runs as one transaction.
-- ============================================================

begin;

create table if not exists public.operator_reports (
  id uuid primary key default gen_random_uuid(),
  reporter_operator_id uuid not null references public.operator_accounts (id),
  reported_operator_id uuid not null references public.operator_accounts (id),
  message_id uuid references public.messages (id) on delete set null,
  conversation_id uuid references public.conversations (id) on delete set null,
  message_content text,
  reason text not null,
  status text not null default 'pending'
    check (status in ('pending', 'resolved')),
  created_at timestamptz not null default now(),
  resolved_at timestamptz,
  -- an operator can report the same message only once
  unique (reporter_operator_id, message_id)
);

create index if not exists operator_reports_status_idx
  on public.operator_reports (status, created_at desc);

alter table public.operator_reports enable row level security;

commit;
