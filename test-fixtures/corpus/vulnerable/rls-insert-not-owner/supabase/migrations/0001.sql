create table public.orders (id uuid primary key, user_id uuid not null, total numeric);
alter table public.orders enable row level security;
create policy "read own orders" on public.orders for select using (auth.uid() = user_id);
-- Any signed-in user can insert an order for ANY user_id.
create policy "insert orders" on public.orders for insert to authenticated with check (auth.uid() is not null);
