-- Unsafe example: RLS is never enabled on this table.
-- Anyone holding the public anon key can read every row through the API.
create table public.profiles (
  id uuid primary key,
  email text not null,
  display_name text
);

-- RLS is enabled here, but there is no policy:
-- the API cannot access any row, which usually means a forgotten policy.
create table public.orders (
  id uuid primary key,
  user_id uuid not null,
  total_cents integer not null
);

alter table public.orders enable row level security;
