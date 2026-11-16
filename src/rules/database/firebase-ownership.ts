import type { Rule, Finding, ScanContext } from '../../types.js';

/**
 * Read-based Firestore rules checks (no requests to Firebase):
 *  - DATABASE_FIREBASE_ANY_SIGNED_IN: a collection any signed-in user can read
 *    or change, because the rule only checks `request.auth != null`. Anyone can
 *    create an account, so one user reaches every other user's documents.
 *  - PAYWALL_SELF_UPGRADE_DB: users may write their own user document with no
 *    limit on which fields change, while the app stores plan or credit fields
 *    there. Anyone can give themselves a paid plan from the browser.
 * (`if true` is reported by DATABASE_FIREBASE_RULES_OPEN.)
 */

interface Allow { path: string; ops: string[]; cond: string; line: number }

/** Every `allow` with its full match path. Comments ignored; tolerant of formatting. */
export function readAllows(rules: string): Allow[] {
  const text = rules.replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));
  const out: Allow[] = [];
  const stack: string[] = [];
  const tokens = text.matchAll(/match\s+(\/\S+)\s+\{|(\})|allow\s+([^:;]+?)\s*(?::\s*if\s+([^;]+))?;/g);
  for (const t of tokens) {
    if (t[1]) { stack.push(t[1]); continue; }
    if (t[2]) { stack.pop(); continue; }
    out.push({
      path: stack.join('').replace(/^\/databases\/\{[^}]+\}\/documents/, ''),
      ops: (t[3] ?? '').split(',').map((o) => o.trim()),
      cond: (t[4] ?? 'true').replace(/\s+/g, ' ').trim(),
      line: text.slice(0, t.index ?? 0).split('\n').length,
    });
  }
  return out;
}

const ONLY_SIGNED_IN = /^\(?\s*request\.auth\s*!=\s*null\s*\)?$/;
const PUBLIC_COLLECTION = /^(products?|prices?|plans?|categories|tags?|posts?|articles?|blog\w*|faqs?|public\w*|config|settings)$/i;
const USER_COLLECTION = /^(users?|profiles?|accounts?|customers?|members?)$/i;
const PAID_FIELD = /\b(plan|tier|isPaid|is_paid|isPro|is_pro|premium|isPremium|subscriptionStatus|subscription_status|credits|creditBalance|role|isAdmin)\b/;

const collectionOf = (path: string) => path.split('/').filter(Boolean)[0] ?? '';
const docVar = (path: string) => path.split('/').filter(Boolean)[1]?.match(/^\{([a-zA-Z_]\w*)\}$/)?.[1];
const writes = (ops: string[]) => ops.some((o) => /^(write|update|create|delete)$/.test(o));
const reads = (ops: string[]) => ops.some((o) => /^(read|get|list)$/.test(o));

function ruleFiles(ctx: ScanContext): string[] {
  return ctx.repo?.files.filter((f) => /(^|\/)firestore\.rules$|\.rules$/.test(f) && !/storage\.rules$/.test(f)) ?? [];
}

export const firebaseAnySignedIn: Rule = {
  id: 'DATABASE_FIREBASE_ANY_SIGNED_IN',
  category: 'database',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const repo = ctx.repo;
    if (!repo) return [];
    const out: Finding[] = [];
    for (const file of ruleFiles(ctx)) {
      for (const a of readAllows(repo.readFile(file) ?? '')) {
        if (!ONLY_SIGNED_IN.test(a.cond)) continue;
        const coll = collectionOf(a.path);
        const wildcard = /\{[^}]*=\*\*\}/.test(a.path);
        if (!coll || (coll.startsWith('{') && !wildcard)) continue;
        if (!wildcard && PUBLIC_COLLECTION.test(coll) && !writes(a.ops)) continue; // catalogs read by every user: by design
        const what = wildcard ? 'every collection' : `every document in "${coll}"`;
        const verb = writes(a.ops) && reads(a.ops) ? 'read and change' : writes(a.ops) ? 'change' : 'read';
        out.push({
          ruleId: 'DATABASE_FIREBASE_ANY_SIGNED_IN',
          category: 'database',
          severity: writes(a.ops) || USER_COLLECTION.test(coll) || wildcard ? 'critical' : 'high',
          cwe: 'CWE-639',
          owasp: 'A01:2021',
          title: `Any signed-in user can ${verb} ${what}`,
          whyItMatters: 'This rule only checks that someone is signed in, and anyone can create an account. So every user can reach every other user\'s documents here, not just their own.',
          evidence: `match ${a.path}: allow ${a.ops.join(', ')}: if ${a.cond}`,
          location: { file, line: a.line },
          fix: 'Also check ownership, for example `if request.auth != null && request.auth.uid == resource.data.ownerId`.',
          fixPrompt: `In firestore.rules, change the rule for ${wildcard ? 'the catch-all match' : `"${coll}"`} so a signed-in user can only ${verb} their own documents (compare request.auth.uid with the document's owner field). Change nothing else.`,
          confidence: 'high',
          mode: 'whitebox',
          source: 'native',
        });
      }
    }
    return out;
  },
};

export const firebaseSelfUpgrade: Rule = {
  // Reports findings under PAYWALL_SELF_UPGRADE_DB, like the Supabase variant.
  id: 'PAYWALL_SELF_UPGRADE_FIREBASE',
  category: 'business_logic',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const repo = ctx.repo;
    if (!repo) return [];
    const out: Finding[] = [];
    for (const file of ruleFiles(ctx)) {
      for (const a of readAllows(repo.readFile(file) ?? '')) {
        const coll = collectionOf(a.path);
        const v = docVar(a.path);
        if (!USER_COLLECTION.test(coll) || !v || !writes(a.ops)) continue;
        if (!new RegExp(String.raw`request\.auth\.uid\s*==\s*${v}\b|\b${v}\s*==\s*request\.auth\.uid`).test(a.cond)) continue;
        if (/affectedKeys|hasOnly|hasAny|diff\(|\.keys\(\)/.test(a.cond)) continue; // fields are limited
        const fields = paidFieldsUsedWith(ctx, coll);
        if (fields.length === 0) continue;
        out.push({
          ruleId: 'PAYWALL_SELF_UPGRADE_DB',
          category: 'business_logic',
          severity: 'high',
          cwe: 'CWE-639',
          owasp: 'A01:2021',
          title: `Users can change their own ${fields.join(', ')} in "${coll}"`,
          whyItMatters: `Each user may write their own "${coll}" document with no limit on which fields change, and your app keeps ${fields.join(', ')} there. Anyone with an account can give themselves a paid plan or more credits from the browser.`,
          evidence: `match ${a.path}: allow ${a.ops.join(', ')}: if ${a.cond}`,
          location: { file, line: a.line },
          fix: `Limit which fields users may change, for example \`request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name', 'photoURL'])\`, and set ${fields.join(', ')} only from your server.`,
          fixPrompt: `In firestore.rules, only let users change safe fields on their own "${coll}" document (use affectedKeys().hasOnly([...]) with the fields they really edit). ${fields.join(', ')} must only be set by the server, for example the payment webhook with the Admin SDK. Change nothing else.`,
          confidence: 'medium',
          verifyHint: `If ${fields[0]} lives in a different collection the user cannot write, this is fine.`,
          mode: 'whitebox',
          source: 'native',
        });
      }
    }
    return out;
  },
};

/** Paid-status field names the app's code writes or reads on documents of this collection. */
function paidFieldsUsedWith(ctx: ScanContext, coll: string): string[] {
  const found = new Set<string>();
  for (const f of ctx.repo?.files ?? []) {
    if (!/\.(ts|tsx|js|jsx|mjs|vue|svelte)$/.test(f) || /(^|\/)(node_modules|dist|build|test|tests|__tests__)\//.test(f)) continue;
    const src = ctx.repo!.readFile(f) ?? '';
    if (!new RegExp(String.raw`["'\`]${coll}["'\`]`).test(src)) continue;
    for (const m of src.matchAll(new RegExp(PAID_FIELD.source, 'g'))) found.add(m[1]!);
  }
  return [...found].slice(0, 4);
}
