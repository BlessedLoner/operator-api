-- ============================================================
-- StripPals: supervisor controls
-- ============================================================
-- 1. queue_controls: pause new work for everyone or one operator type.
-- 2. manager_team_members + manager_view_settings: which operators a
--    manager sees, how far back, how many rows, and whether they can
--    see the Managers list. Managers with team_only = false (the
--    default) keep seeing everything, exactly as today.
-- 3. staff_messages: chat/report thread between each manager and the
--    supervisors.
-- Additive only. Only the backend (service role) uses these tables.
-- ============================================================

begin;

create table if not exists public.queue_controls (
  scope      text primary key
               check (scope in ('all', 'regular', 'stopped', 'poke', 'outreach')),
  paused     boolean not null default false,
  message    text,
  updated_by uuid references public.managers(id) on delete set null,
  updated_at timestamptz not null default now()
);

insert into public.queue_controls (scope) values
  ('all'), ('regular'), ('stopped'), ('poke'), ('outreach')
on conflict (scope) do nothing;

create table if not exists public.manager_team_members (
  manager_id  uuid not null references public.managers(id) on delete cascade,
  operator_id uuid not null references public.operator_accounts(id) on delete cascade,
  added_at    timestamptz not null default now(),
  primary key (manager_id, operator_id)
);

create index if not exists manager_team_members_operator_idx
  on public.manager_team_members (operator_id);

create table if not exists public.manager_view_settings (
  manager_id       uuid primary key references public.managers(id) on delete cascade,
  team_only        boolean not null default false,
  history_days     integer check (history_days is null or history_days between 1 and 3650),
  max_rows         integer check (max_rows is null or max_rows between 10 and 100000),
  can_see_managers boolean not null default true,
  updated_by       uuid references public.managers(id) on delete set null,
  updated_at       timestamptz not null default now()
);

create table if not exists public.staff_messages (
  id                uuid primary key default gen_random_uuid(),
  thread_manager_id uuid not null references public.managers(id) on delete cascade,
  sender_manager_id uuid references public.managers(id) on delete set null,
  kind              text not null default 'message' check (kind in ('message', 'report')),
  body              text not null check (char_length(body) between 1 and 4000),
  created_at        timestamptz not null default now(),
  read_at           timestamptz
);

create index if not exists staff_messages_thread_idx
  on public.staff_messages (thread_manager_id, created_at desc);

alter table public.queue_controls        enable row level security;
alter table public.manager_team_members  enable row level security;
alter table public.manager_view_settings enable row level security;
alter table public.staff_messages        enable row level security;
revoke all on public.queue_controls        from anon, authenticated;
revoke all on public.manager_team_members  from anon, authenticated;
revoke all on public.manager_view_settings from anon, authenticated;
revoke all on public.staff_messages        from anon, authenticated;

commit;
