create table public.profiles (id uuid primary key references auth.users, display_name text, plan text default 'free', credits int default 0);
alter table public.profiles enable row level security;
create policy "read own profile" on public.profiles for select using (auth.uid() = id);
create policy "update own profile" on public.profiles for update using (auth.uid() = id);
-- plan and credits can only change through the server (service role); users can't touch them.
create or replace function public.keep_paid_fields() returns trigger language plpgsql as $$
begin
  if auth.role() <> 'service_role' then
    new.plan := old.plan;
    new.credits := old.credits;
  end if;
  return new;
end $$;
create trigger keep_paid_fields before update on public.profiles for each row execute function public.keep_paid_fields();
