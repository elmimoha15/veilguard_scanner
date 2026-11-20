/**
 * Opengrep parity: does our Opengrep rule pack find exactly what the native
 * rules find, on the precision corpus (plus the QuickCart and clean-app
 * fixtures)? For every rule in the pack and every repo case, the native rule
 * firing (medium or worse) must match the Opengrep rule firing.
 *
 * Until this matches, the native rules stay on (Opengrep only adds findings,
 * and duplicates of a native finding are dropped). Run: `npm run parity`
 * (needs opengrep on PATH or OPENGREP_BIN).
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildContext } from '../src/engine/recon.js';
import { runScan } from '../src/engine/runner.js';
import { detectEngines, runOpengrep } from '../src/engine/engines.js';
import { normalizeOpengrep } from '../src/engine/normalize.js';
import { CORPUS, SEV_RANK, loadCases } from './corpus.js';

const RULES = fileURLToPath(new URL('../opengrep-rules/', import.meta.url));
const FIXTURES = fileURLToPath(new URL('../test-fixtures/', import.meta.url));

/** Veilguard ruleIds our pack reports (metadata.veilguard.ruleId of each rule). */
export function packRuleIds(): string[] {
  const ids = new Set<string>();
  for (const f of readdirSync(RULES).filter((n) => n.endsWith('.yaml'))) {
    for (const m of readFileSync(join(RULES, f), 'utf8').matchAll(/^\s+ruleId: ([A-Z_]+)\s*$/gm)) ids.add(m[1]!);
  }
  return [...ids];
}

export interface ParityRow { ruleId: string; native: string[]; opengrep: string[]; mismatches: string[] }

/** Null when opengrep is not installed. */
export async function opengrepParity(): Promise<ParityRow[] | null> {
  if (!(await detectEngines()).opengrep) return null;
  const ids = packRuleIds();
  const cases: [string, string][] = loadCases()
    .filter(([, meta]) => !meta.url)
    .map(([name]) => [name, join(CORPUS, name)]);
  cases.push(['vulnerable/quickcart', join(FIXTURES, 'vulnerable/quickcart')], ['safe/clean-app', join(FIXTURES, 'safe/clean-app')]);

  // One Opengrep run over every fixture (each start costs seconds), split by case.
  const all = normalizeOpengrep(await runOpengrep(FIXTURES, RULES), FIXTURES);
  const rows = new Map<string, ParityRow>(ids.map((id) => [id, { ruleId: id, native: [], opengrep: [], mismatches: [] }]));
  for (const [name, dir] of cases) {
    const prefix = relative(FIXTURES, dir) + '/';
    const native = (await runScan(await buildContext({ type: 'repo', value: dir }), { skipEngines: true })).findings
      .filter((f) => SEV_RANK[f.severity] >= SEV_RANK.medium);
    const og = all.filter((f) => f.location?.file?.startsWith(prefix));
    for (const row of rows.values()) {
      const n = native.some((f) => f.ruleId === row.ruleId);
      const o = og.some((f) => f.ruleId === row.ruleId);
      if (n) row.native.push(name);
      if (o) row.opengrep.push(name);
      if (n !== o) row.mismatches.push(`${name}: ${n ? 'native only' : 'Opengrep only'}`);
    }
  }
  return [...rows.values()];
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const rows = await opengrepParity();
  if (!rows) {
    console.log('opengrep is not installed (put it on PATH or set OPENGREP_BIN).');
    process.exit(1);
  }
  for (const r of rows) {
    console.log(`${r.mismatches.length ? 'DIFF ' : 'MATCH'}  ${r.ruleId}  native: ${r.native.length}  opengrep: ${r.opengrep.length}`);
    for (const m of r.mismatches) console.log(`         ${m}`);
  }
  process.exit(rows.every((r) => r.mismatches.length === 0) ? 0 : 1);
}
