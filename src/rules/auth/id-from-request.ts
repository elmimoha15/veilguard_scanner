import type { Rule, Finding, ScanContext } from '../../types.js';
import { forEachFile, isSourceFile } from '../_shared.js';
import { classifyFile } from '../../engine/file-context.js';

/**
 * Read-based check: "one user can read another user's data through your server".
 *
 * A server route (API route, server action, edge or cloud function) uses an
 * admin client (Supabase service role, Firebase Admin), which skips your
 * database rules, and loads a record by an id taken straight from the request,
 * with no sign that it checks who is asking. Anyone who changes the id in the
 * URL or body gets someone else's record.
 */

const SERVER_PATH = /(^|\/)(pages|app)\/api\/|(^|\/)route\.[cm]?[jt]s$|(^|\/)supabase\/functions\/|(^|\/)(functions|server|api|netlify\/functions|lambda)\//;
const ADMIN_CLIENT = /SERVICE_ROLE|service_role|serviceRole|supabaseAdmin|firebase-admin|admin\.firestore\(\)|getFirestore\(\s*\)\s*(?:;|$)/m;
const ID_FROM_REQUEST = String.raw`(?:req|request)\.(?:query|params|body)\.\w+|\bparams\.\w*[iI]d\b|\bbody\.\w*[iI]d\b|searchParams\.get\(\s*['"]\w*id['"]\s*\)|\bctx\.params\.\w+`;
const QUERY_BY_ID = new RegExp(String.raw`\.eq\(\s*['"]id['"]\s*,\s*(?:${ID_FROM_REQUEST})|\.(?:doc|findUnique|findFirst|findById)\(\s*(?:\{\s*where\s*:\s*\{\s*id\s*:\s*)?(?:${ID_FROM_REQUEST})`);
const OWNER_CHECK = /auth\.getUser|getUser\(|getSession|verifyIdToken|getServerSession|currentUser|session\.user|user\.id\b|userId\b|\.eq\(\s*['"](user_id|owner|owner_id|created_by|author_id|profile_id)['"]|\buid\b|auth\(\)|requireAuth|withAuth|clerk/;

export const idFromRequest: Rule = {
  id: 'AUTH_ID_FROM_REQUEST',
  category: 'auth',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const out: Finding[] = [];
    forEachFile(ctx, (p) => isSourceFile(p) && SERVER_PATH.test(p) && classifyFile(p) === 'source', (path, src) => {
      if (!ADMIN_CLIENT.test(src) || OWNER_CHECK.test(src)) return;
      const m = QUERY_BY_ID.exec(src);
      if (!m) return;
      out.push({
        ruleId: 'AUTH_ID_FROM_REQUEST',
        category: 'auth',
        severity: 'high',
        cwe: 'CWE-639',
        owasp: 'A01:2021',
        title: 'A server route loads records by an id from the request without checking who is asking',
        whyItMatters: 'This route uses an admin database client, which skips your database rules, and fetches a record by an id the caller sends. Anyone can change that id and get another user\'s data.',
        evidence: m[0].slice(0, 120),
        location: { file: path, line: src.slice(0, m.index).split('\n').length },
        fix: 'Check who is signed in first, then only return the record if it belongs to them, for example `.eq(\'id\', id).eq(\'user_id\', user.id)`. Or use the user\'s own client so your database rules apply.',
        fixPrompt: 'In this server route, get the signed-in user first and only return the record when it belongs to them (filter by the owner column as well as the id). If you can, use the normal user client instead of the admin/service role client so the database rules apply. Change nothing else.',
        confidence: 'medium',
        verifyHint: 'If this route is only called by your own server with ids you trust, or the auth check lives in shared middleware, this is fine.',
        mode: 'whitebox',
        source: 'native',
      });
    });
    return out;
  },
};
