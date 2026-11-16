create table public.profiles (id uuid primary key references auth.users, display_name text, plan text default 'free', credits int default 0);
alter table public.profiles enable row level security;
create policy "read own profile" on public.profiles for select using (auth.uid() = id);
-- Users update their own row, including plan and credits.
create policy "update own profile" on public.profiles for update using (auth.uid() = id);
