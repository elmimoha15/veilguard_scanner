create table public.notes (id uuid primary key, owner_id uuid not null, body text);
alter table public.notes enable row level security;
create policy "read own notes" on public.notes for select using (auth.uid() = owner_id);
-- The owner can edit, but WITH CHECK lets them hand the row to someone else.
create policy "edit own notes" on public.notes for update to authenticated using (auth.uid() = owner_id) with check (true);
