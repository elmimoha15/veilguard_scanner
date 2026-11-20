import type { Rule, Finding, ScanContext } from '../../types.js';
import { debug } from '../../engine/helpers.js';

/**
 * Firebase's official security rules linter (@firebase/eslint-plugin-security-rules,
 * Apache-2.0, pinned) run in-process over firestore/storage rules files. It uses
 * the same ANTLR grammar Firebase deploys with, so it can tell us what our own
 * reader cannot: DATABASE_FIREBASE_RULES_INVALID, the file does not parse.
 * Firebase refuses to deploy it, so whatever rules are live now stay live.
 * (Its open-read/write checks only see a literal `if true`, which
 * DATABASE_FIREBASE_RULES_OPEN already reports, so they are not used.)
 * Read-only: it only parses files in the connected repo.
 */
type LintMessage = { ruleId: string | null; line: number; fatal?: boolean; message: string };
let lint: ((text: string) => LintMessage[]) | null = null;

async function linter(): Promise<(text: string) => LintMessage[]> {
  if (lint) return lint;
  // Loaded only for repos that have rules files (URL scans never pay for ESLint).
  const [{ Linter }, plugin] = await Promise.all([import('eslint'), import('@firebase/eslint-plugin-security-rules')]);
  const fb = (plugin as { default?: unknown }).default ?? plugin;
  const config = [{
    files: ['**/*.rules'],
    plugins: { fb: fb as never },
    languageOptions: { parser: (fb as { parser: never }).parser },
    rules: {},
  }];
  const l = new Linter({ configType: 'flat' });
  lint = (text) => l.verify(text, config, { filename: 'firestore.rules' }) as LintMessage[];
  return lint;
}

const isRulesFile = (f: string) => /(^|\/)(firestore|storage)\.rules$/.test(f);

export const firebaseRulesLinter: Rule = {
  id: 'FIREBASE_RULES_LINTER',
  category: 'database',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const files = ctx.repo?.files.filter(isRulesFile) ?? [];
    if (files.length === 0) return [];
    let run: (text: string) => LintMessage[];
    try {
      run = await linter();
    } catch (err) {
      debug('firebase rules linter unavailable', (err as Error).message);
      return [];
    }
    const out: Finding[] = [];
    for (const file of files) {
      const text = ctx.repo!.readFile(file);
      if (!text) continue;
      let msgs: LintMessage[];
      try {
        msgs = run(text);
      } catch (err) {
        debug(`firebase rules linter failed on ${file}`, (err as Error).message);
        continue;
      }
      const fatal = msgs.find((m) => m.fatal);
      if (fatal) {
        out.push({
          ruleId: 'DATABASE_FIREBASE_RULES_INVALID',
          category: 'database',
          severity: 'medium',
          cwe: 'CWE-1220',
          owasp: 'A05:2021',
          title: 'Your Firebase rules file has a mistake, so it will not deploy',
          whyItMatters: 'Firebase refuses to deploy security rules that do not parse. Whatever rules are live now (often the open test mode rules) stay live, and the rules in your repo never take effect.',
          evidence: fatal.message.replace(/^Parsing error:\s*/, '').slice(0, 120),
          location: { file, line: fatal.line },
          fix: 'Fix the mistake on this line, then deploy the rules again with `firebase deploy --only firestore:rules`.',
          fixPrompt: `Fix the syntax error in ${file} near line ${fatal.line} so the Firebase security rules parse and deploy. Do not loosen any rule. Change nothing else.`,
          confidence: 'high',
          mode: 'whitebox',
          source: 'firebase-rules-linter',
        });
        continue;
      }
    }
    return out;
  },
};
