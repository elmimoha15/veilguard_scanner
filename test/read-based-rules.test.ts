import { describe, it, expect } from 'vitest';
import { parsePolicies, checksOwner } from '../src/rules/database/sql-policies.js';
import { readAllows } from '../src/rules/database/firebase-ownership.js';

describe('policy parser', () => {
  it('reads command, roles, USING and WITH CHECK, including nested parentheses', () => {
    const [p] = parsePolicies('m.sql', `create policy "edit" on public.notes for update to authenticated
      using ((select auth.uid()) = owner_id) with check (owner_id = (select auth.uid()));`);
    expect(p).toMatchObject({ table: 'notes', cmd: 'update', roles: ['authenticated'], using: '(select auth.uid()) = owner_id', withCheck: 'owner_id = (select auth.uid())' });
  });
  it('defaults to ALL and no roles; comments never count', () => {
    const [p] = parsePolicies('m.sql', `-- create policy "fake" on x for insert with check (true);\ncreate policy p on t using (true);`);
    expect(p).toMatchObject({ table: 't', cmd: 'all', roles: [], using: 'true', withCheck: null });
  });
  it('owner checks: auth.uid() compared with a column, either side, with or without select', () => {
    expect(checksOwner('auth.uid() = user_id')).toBe(true);
    expect(checksOwner('user_id = (select auth.uid())')).toBe(true);
    expect(checksOwner("auth.jwt() ->> 'sub' = owner")).toBe(true);
    expect(checksOwner('auth.uid() is not null')).toBe(false);
    expect(checksOwner('true')).toBe(false);
    expect(checksOwner(null)).toBe(false);
  });
});

describe('Firestore rules reader', () => {
  it('tracks the full match path and condition of each allow', () => {
    const allows = readAllows(`service cloud.firestore {
      match /databases/{database}/documents {
        match /users/{uid} {
          allow read, update: if request.auth.uid == uid; // owner
        }
      }
    }`);
    expect(allows).toEqual([{ path: '/users/{uid}', ops: ['read', 'update'], cond: 'request.auth.uid == uid', line: 4 }]);
  });
});
