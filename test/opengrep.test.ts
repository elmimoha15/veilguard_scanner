/**
 * Opengrep: only results from OUR rule pack become findings, with our wording,
 * and a native finding of the same rule in the same file wins.
 */
import { describe, it, expect } from 'vitest';
import { normalizeOpengrep } from '../src/engine/normalize.js';
import { packRuleIds } from './parity.js';
import { rules } from '../src/rules/index.js';

const ours = { veilguard: { ruleId: 'INJECTION_SQL', category: 'injection', severity: 'critical', confidence: 'high', cwe: 'CWE-89', title: 'SQL is built by gluing strings together', why: 'Request data goes into SQL.', fix: 'Use parameters.', fixPrompt: 'Use parameters. Change nothing else.' } };
const raw = (results: unknown[]) => JSON.stringify({ results, errors: [] });

describe('normalizeOpengrep', () => {
  it('maps our rules to findings with our wording and source opengrep', () => {
    const [f] = normalizeOpengrep(raw([{ check_id: 'opengrep-rules.INJECTION_SQL', path: '/r/app/api/x.ts', start: { line: 3 }, extra: { lines: 'db.query(`… ${req.query.id}`)', metadata: ours } }]), '/r');
    expect(f).toMatchObject({ ruleId: 'INJECTION_SQL', severity: 'critical', source: 'opengrep', location: { file: 'app/api/x.ts', line: 3 }, title: 'SQL is built by gluing strings together' });
  });
  it('drops any result without our metadata (a rule we did not write)', () => {
    expect(normalizeOpengrep(raw([{ check_id: 'someone.else.rule', path: '/r/a.ts', start: { line: 1 }, extra: { message: 'x', metadata: {} } }]), '/r')).toEqual([]);
  });
  it('tolerates empty or broken output', () => {
    expect(normalizeOpengrep(null, '/r')).toEqual([]);
    expect(normalizeOpengrep('not json', '/r')).toEqual([]);
  });
});

describe('rule pack', () => {
  it('every Opengrep rule maps to a native rule we already have', () => {
    const native = new Set(rules.map((r) => r.id));
    for (const id of packRuleIds()) expect(native.has(id), id).toBe(true);
  });
});
