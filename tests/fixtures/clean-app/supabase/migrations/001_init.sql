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

-- Safe versions of the view, function and role checks.
create view public.my_todos with (security_invoker = true) as select id, title from public.todos;
create policy "admins delete" on public.todos for delete to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create function public.clear_todos() returns void language sql security definer set search_path = ''
  as $$ delete from public.todos where user_id = auth.uid() $$;
