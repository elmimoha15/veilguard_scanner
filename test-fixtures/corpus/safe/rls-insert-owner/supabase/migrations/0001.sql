create table public.orders (id uuid primary key, user_id uuid not null, total numeric);
alter table public.orders enable row level security;
create policy "read own orders" on public.orders for select using (auth.uid() = user_id);
create policy "insert own orders" on public.orders for insert to authenticated with check (auth.uid() = user_id);
create policy "update own orders" on public.orders for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
