import type { ScanContext } from '../../types.js';

/**
 * Small, tolerant reader for the Supabase/Postgres pieces of migration files:
 * table columns, row level security policies (with their USING and WITH CHECK
 * expressions), triggers, and column-level grants. Shared by the read-based
 * ownership and paywall rules. Nothing here executes SQL.
 */

const QUALIFIED = String.raw`(?:"?[a-z_][a-z0-9_]*"?\s*\.\s*)?"?([a-z_][a-z0-9_]*)"?`;

export interface Policy {
  name: string;
  table: string;
  cmd: 'select' | 'insert' | 'update' | 'delete' | 'all';
  roles: string[];
  using: string | null;
  withCheck: string | null;
  file: string;
  line: number;
}

/** The text inside the parentheses that open at `start` (which points at "("). */
function parenBody(s: string, start: number): string | null {
  if (s[start] !== '(') return null;
  let depth = 0;
  for (let i = start; i < s.length; i++) {
    if (s[i] === '(') depth++;
    else if (s[i] === ')' && --depth === 0) return s.slice(start + 1, i);
  }
  return null;
}

const stripComments = (sql: string) => sql.replace(/--[^\n]*/g, (m) => ' '.repeat(m.length));

export function parsePolicies(file: string, raw: string): Policy[] {
  const sql = stripComments(raw);
  const out: Policy[] = [];
  const re = new RegExp(String.raw`create\s+policy\s+(?:"[^"]*"|\S+)\s+on\s+${QUALIFIED}`, 'gi');
  for (const m of sql.matchAll(re)) {
    const begin = m.index ?? 0;
    // The statement runs to the next `;` outside parentheses.
    let depth = 0;
    let end = begin;
    for (; end < sql.length; end++) {
      if (sql[end] === '(') depth++;
      else if (sql[end] === ')') depth--;
      else if (sql[end] === ';' && depth === 0) break;
    }
    const stmt = sql.slice(begin, end);
    const lower = stmt.toLowerCase();
    const cmd = (lower.match(/\sfor\s+(select|insert|update|delete|all)\b/)?.[1] ?? 'all') as Policy['cmd'];
    const roles = (lower.match(/\sto\s+([a-z_,\s]+?)(?=\s+(?:using|with)\b|$)/)?.[1] ?? '')
      .split(',').map((r) => r.trim()).filter(Boolean);
    const u = lower.search(/\susing\s*\(/);
    const w = lower.search(/\swith\s+check\s*\(/);
    const using = u >= 0 ? parenBody(stmt, stmt.indexOf('(', u)) : null;
    const withCheck = w >= 0 ? parenBody(stmt, stmt.indexOf('(', w)) : null;
    out.push({
      name: stmt.match(/create\s+policy\s+"([^"]*)"/i)?.[1] ?? '',
      table: m[1]!.toLowerCase(),
      cmd,
      roles,
      using: using?.trim() ?? null,
      withCheck: withCheck?.trim() ?? null,
      file,
      line: raw.slice(0, begin).split('\n').length,
    });
  }
  return out;
}

/** Columns per table, from `create table` bodies and `alter table … add column`. */
export function tableColumns(repo: NonNullable<ScanContext['repo']>): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  const add = (t: string, cols: string[]) => {
    const set = out.get(t) ?? new Set<string>();
    cols.forEach((c) => set.add(c));
    out.set(t, set);
  };
  for (const file of repo.sqlFiles) {
    const sql = stripComments(repo.readFile(file) ?? '');
    for (const m of sql.matchAll(new RegExp(String.raw`create\s+table\s+(?:if\s+not\s+exists\s+)?${QUALIFIED}\s*\(`, 'gi'))) {
      const body = parenBody(sql, (m.index ?? 0) + m[0].length - 1) ?? '';
      const cols: string[] = [];
      let depth = 0;
      let cur = '';
      for (const ch of body + ',') {
        if (ch === '(') depth++;
        if (ch === ')') depth--;
        if (ch === ',' && depth === 0) {
          const name = cur.trim().match(/^"?([a-z_][a-z0-9_]*)"?\s+[a-z]/i)?.[1]?.toLowerCase();
          if (name && !/^(constraint|primary|foreign|unique|check|exclude|like)$/.test(name)) cols.push(name);
          cur = '';
          continue;
        }
        cur += ch;
      }
      add(m[1]!.toLowerCase(), cols);
    }
    for (const m of sql.matchAll(new RegExp(String.raw`alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?${QUALIFIED}\s+add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?"?([a-z_][a-z0-9_]*)"?`, 'gi'))) {
      add(m[1]!.toLowerCase(), [m[2]!.toLowerCase()]);
    }
  }
  return out;
}

/** Tables with a trigger on update, or column-level update grants/revokes: changes to some columns are controlled. */
export function guardedTables(repo: NonNullable<ScanContext['repo']>): Set<string> {
  const out = new Set<string>();
  for (const file of repo.sqlFiles) {
    const sql = stripComments(repo.readFile(file) ?? '');
    for (const m of sql.matchAll(new RegExp(String.raw`create\s+(?:or\s+replace\s+)?trigger\s+\S+\s+before\s+[a-z\s]*update[a-z\s]*\s+on\s+${QUALIFIED}`, 'gi'))) out.add(m[1]!.toLowerCase());
    for (const m of sql.matchAll(new RegExp(String.raw`(?:revoke\s+update|grant\s+update\s*\()[\s\S]*?\son\s+(?:table\s+)?${QUALIFIED}`, 'gi'))) out.add(m[1]!.toLowerCase());
  }
  return out;
}

/** Columns that hold who owns a row. */
export const OWNER_COLUMN = /^(user_id|owner|owner_id|created_by|author_id|profile_id|account_id|uid|creator_id|member_id)$/;

/** An expression that ties the row to the caller (auth.uid() compared with a column). */
export function checksOwner(expr: string | null): boolean {
  if (!expr) return false;
  const e = expr.replace(/\s+/g, ' ').toLowerCase();
  const uid = String.raw`(?:\(\s*select\s+auth\.uid\(\)\s*\)|auth\.uid\(\)|\(\s*select\s+auth\.jwt\(\)[^)]*\)|auth\.jwt\(\)\s*->>\s*'sub')`;
  return new RegExp(String.raw`${uid}\s*=\s*"?[a-z_]+"?|"?[a-z_]+"?\s*=\s*${uid}|${uid}\s+in\s*\(`).test(e);
}

/** True when the policy applies to people who are not signed in. */
export const appliesToAnon = (p: Policy) => p.roles.length === 0 || p.roles.includes('anon') || p.roles.includes('public');
export const serviceOnly = (p: Policy) => p.roles.length > 0 && p.roles.every((r) => r === 'service_role' || r === 'postgres' || r === 'supabase_admin');
