import type { Rule, Finding, ScanContext } from '../../types.js';
import { parsePolicies, tableColumns, guardedTables, OWNER_COLUMN, checksOwner, appliesToAnon, serviceOnly, type Policy } from './sql-policies.js';

/**
 * Read-based check: "one user can save or move rows as someone else".
 *
 * A row level security policy that lets users INSERT or UPDATE rows on a table
 * that has an owner column, without a WITH CHECK that ties the new row to the
 * caller. Any signed-in user (or anyone, for anon policies) can then write rows
 * that belong to another user, or hand their row to someone else.
 *
 * Read-only: works from migration files; nothing is sent to the database.
 * (`using (true)` on writes is reported by DATABASE_RLS_PERMISSIVE_POLICY.)
 */
export const supabaseWriteOwnership: Rule = {
  id: 'DATABASE_RLS_WRITE_NOT_OWNER_CHECKED',
  category: 'database',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const repo = ctx.repo;
    if (!repo || repo.sqlFiles.length === 0) return [];
    const columns = tableColumns(repo);
    const out: Finding[] = [];
    for (const file of repo.sqlFiles) {
      for (const p of parsePolicies(file, repo.readFile(file) ?? '')) {
        if (serviceOnly(p) || (p.cmd !== 'insert' && p.cmd !== 'update' && p.cmd !== 'all')) continue;
        const cols = columns.get(p.table);
        const ownerCols = cols ? [...cols].filter((c) => OWNER_COLUMN.test(c)) : [];
        if (ownerCols.length === 0) continue;
        if (!writeEscapesOwner(p)) continue;
        const anyone = appliesToAnon(p) && !p.roles.includes('authenticated');
        out.push({
          ruleId: 'DATABASE_RLS_WRITE_NOT_OWNER_CHECKED',
          category: 'database',
          severity: anyone ? 'critical' : 'high',
          cwe: 'CWE-639',
          owasp: 'A01:2021',
          title: p.cmd === 'insert'
            ? `${anyone ? 'Anyone' : 'Any signed-in user'} can add rows to "${p.table}" in someone else's name`
            : `${anyone ? 'Anyone' : 'Any signed-in user'} can change who owns rows in "${p.table}"`,
          whyItMatters: `The "${p.name || p.cmd}" policy lets people write to "${p.table}" without checking that ${ownerCols[0]} is their own account, so one user can create or move data into another user's account.`,
          evidence: `${p.cmd.toUpperCase()} on ${p.table}: with check (${p.withCheck ?? 'none'})`,
          location: { file: p.file, line: p.line },
          fix: `Add an owner check to the policy, for example \`with check (auth.uid() = ${ownerCols[0]})\`.`,
          fixPrompt: `In the Supabase policy "${p.name || p.cmd}" on the "${p.table}" table, add \`with check (auth.uid() = ${ownerCols[0]})\` so users can only write rows they own. Change nothing else.`,
          confidence: 'high',
          mode: 'whitebox',
          source: 'native',
        });
      }
    }
    return out;
  },
};

/**
 * For INSERT the WITH CHECK is the only guard (missing = allow all). For UPDATE,
 * a missing WITH CHECK falls back to USING, so only an explicit WITH CHECK that
 * does not look at the owner lets a row be handed to someone else.
 */
function writeEscapesOwner(p: Policy): boolean {
  const literalTrue = (e: string | null) => !!e && /^\(?\s*true\s*\)?$/i.test(e.trim());
  if (p.cmd === 'insert') return !checksOwner(p.withCheck);
  if (p.withCheck === null) return false; // falls back to USING (owner-scoped or reported elsewhere)
  if (literalTrue(p.using)) return false; // `using (true)` is reported by the permissive-policy rule
  return checksOwner(p.using) && !checksOwner(p.withCheck);
}

/** Columns that decide what someone has paid for or may do. */
export const PAID_COLUMN = /^(plan|plan_id|plan_name|tier|is_paid|paid|has_paid|is_pro|pro|is_premium|premium|subscription|subscription_status|subscription_tier|subscription_plan|credits|credit_balance|balance|role|is_admin|stripe_price_id)$/;

/**
 * Read-based check: "paywall skip". A table holds plan or credit columns and
 * its RLS lets each user update their own row, with no trigger or column-level
 * grant guarding those columns. Anyone with an account can give themselves a
 * paid plan, more credits or an admin role straight from the browser.
 */
export const supabaseSelfUpgrade: Rule = {
  id: 'PAYWALL_SELF_UPGRADE_DB',
  category: 'business_logic',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const repo = ctx.repo;
    if (!repo || repo.sqlFiles.length === 0) return [];
    const columns = tableColumns(repo);
    const guarded = guardedTables(repo);
    const out: Finding[] = [];
    const seen = new Set<string>();
    for (const file of repo.sqlFiles) {
      for (const p of parsePolicies(file, repo.readFile(file) ?? '')) {
        if (p.cmd !== 'update' && p.cmd !== 'all') continue;
        if (serviceOnly(p) || seen.has(p.table) || guarded.has(p.table)) continue;
        if (!checksOwner(p.using) && !checksOwner(p.withCheck)) continue; // not an "own row" policy
        const paid = [...(columns.get(p.table) ?? [])].filter((c) => PAID_COLUMN.test(c));
        if (paid.length === 0) continue;
        seen.add(p.table);
        out.push({
          ruleId: 'PAYWALL_SELF_UPGRADE_DB',
          category: 'business_logic',
          severity: 'high',
          cwe: 'CWE-639',
          owasp: 'A01:2021',
          title: `Users can change their own ${paid.join(', ')} in "${p.table}"`,
          whyItMatters: `Each user may update their own row in "${p.table}", and nothing stops them changing ${paid.join(', ')}. Anyone with an account can give themselves a paid plan or more credits from the browser, without paying.`,
          evidence: `${p.cmd.toUpperCase()} policy "${p.name}" on ${p.table}; paid columns: ${paid.join(', ')}; no trigger or column grant found`,
          location: { file: p.file, line: p.line },
          fix: `Stop users updating ${paid.join(', ')} themselves: set them only from your server (for example your payment webhook), and add a trigger or column-level grant so the user's own update cannot change them.`,
          fixPrompt: `In Supabase, make sure users cannot change ${paid.join(', ')} on the "${p.table}" table themselves. Only the server (for example the payment webhook, using the service role) may set them. Add a trigger or column-level privileges that block user updates to those columns. Change nothing else.`,
          // A guard could live outside the migrations we can see.
          confidence: 'medium',
          verifyHint: `If a trigger or server-only function already protects ${paid.join(', ')}, this is fine. Try updating your own ${paid[0]} from the browser console to confirm it is blocked.`,
          mode: 'whitebox',
          source: 'native',
        });
      }
    }
    return out;
  },
};
