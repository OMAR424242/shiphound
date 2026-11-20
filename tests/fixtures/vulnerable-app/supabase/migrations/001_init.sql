-- Table without RLS that is granted to anon: critical.
create table public.profiles (
  id uuid primary key,
  email text
);
grant select on public.profiles to anon;

-- RLS on, but the policy lets anon do anything.
create table public.notes (
  id bigint primary key,
  body text
);
alter table public.notes enable row level security;
create policy "anyone can write" on public.notes for insert to anon with check (true);
