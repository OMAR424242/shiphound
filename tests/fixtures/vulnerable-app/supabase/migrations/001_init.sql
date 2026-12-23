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

-- Users can edit user_metadata, so anyone can make themselves an admin.
create policy "admins delete" on public.notes for delete to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

-- A view runs with its owner's rights, so it shows every note.
create view public.note_list as select id, body from public.notes;

-- Anyone can call this through the API, and it never checks who they are.
create function public.wipe_notes() returns void language sql security definer
  as $$ delete from public.notes $$;
