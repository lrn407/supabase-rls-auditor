-- Safe example: RLS enabled, with policies scoped to the signed-in user.
create table public.profiles (
  id uuid primary key,
  email text not null,
  display_name text
);

alter table public.profiles enable row level security;

create policy "users can read their own profile"
  on public.profiles
  for select
  using (auth.uid() = id);

create policy "users can update their own profile"
  on public.profiles
  for update
  using (auth.uid() = id)
  with check (auth.uid() = id);
