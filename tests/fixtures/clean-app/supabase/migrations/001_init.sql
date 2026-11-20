-- Renamed, then RLS enabled under the new name.
create table public.todos_old (
  id bigint primary key,
  user_id uuid not null,
  title text
);
alter table public.todos_old rename to todos;
alter table public.todos enable row level security;
create policy "owner reads" on public.todos for select to authenticated using ((select auth.uid()) = user_id);

-- CTAS table with RLS enabled.
create table public.todo_snapshot as select * from public.todos;
alter table public.todo_snapshot enable row level security;

-- A restrictive policy can only narrow access, so using (true) is harmless.
create policy "always allow check" on public.todos as restrictive for all to anon using (true);
