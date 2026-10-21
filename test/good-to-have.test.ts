import { describe, it, expect } from 'vitest';
import { httpHeaders } from '../src/rules/web-config/http-headers.js';
import { nextConfig } from '../src/rules/web-config/nextconfig.js';
import { SECURITY_HEADERS, SECURITY_HEADERS_RULE_ID, securityHeadersFinding } from '../src/rules/web-config/security-headers.js';
import { runScan } from '../src/engine/runner.js';
import { grade, countBySeverity } from '../src/engine/grade.js';
import { makeRepoContext, makeHttpContext } from './helpers.js';
import type { Finding } from '../src/types.js';

const headersFinding = (n = 6) => securityHeadersFinding(SECURITY_HEADERS.slice(0, n), { url: 'https://x.test' }, 'blackbox')!;
const issue = (severity: Finding['severity'], confidence: Finding['confidence'] = 'high'): Finding => ({
  ruleId: `X_${severity}_${Math.random()}`, category: 'injection', severity, title: 't', whyItMatters: 'w', confidence, mode: 'whitebox', source: 'native',
});

describe('security headers: one grouped "Good to have" finding', () => {
  it('a site missing every header gets exactly ONE low finding listing all 6', async () => {
    const out = (await httpHeaders.run(makeHttpContext({ headers: {} }))).filter((f) => f.ruleId === SECURITY_HEADERS_RULE_ID);
    expect(out).toHaveLength(1);
    const f = out[0]!;
    expect(f.severity).toBe('low');
    expect(f.goodToHave).toBe(true);
    expect(f.title).toBe('Your site is missing 6 recommended security headers');
    expect(f.headers?.map((h) => h.name)).toEqual(SECURITY_HEADERS.map((h) => h.label));
    expect(f.headers?.every((h) => h.stops.length > 10)).toBe(true);
    // Values are fix content (paid): only in `fix`, never in the public list.
    for (const h of SECURITY_HEADERS) expect(f.fix).toContain(h.value);
    // Exact fixes for each common host.
    for (const host of ['Next.js', 'Vercel', 'Netlify', 'Firebase Hosting']) expect(f.fix).toContain(host);
  });

  it('lists only the headers that are actually missing (singular title for one)', async () => {
    const headers = Object.fromEntries(SECURITY_HEADERS.filter((h) => h.header !== 'permissions-policy').map((h) => [h.header, h.value]));
    const out = await httpHeaders.run(makeHttpContext({ headers }));
    expect(out).toHaveLength(1);
    expect(out[0]!.title).toBe('Your site is missing 1 recommended security header');
    expect(out[0]!.headers?.map((h) => h.name)).toEqual(['Permissions-Policy']);
  });

  it('CSP frame-ancestors covers X-Frame-Options', async () => {
    const out = await httpHeaders.run(makeHttpContext({ headers: { 'content-security-policy': "frame-ancestors 'none'" } }));
    expect(out[0]!.headers?.map((h) => h.name)).not.toContain('X-Frame-Options');
  });

  it('repo scans use the same rule id and group the same way', async () => {
    const out = (await nextConfig.run(makeRepoContext({ 'next.config.js': 'module.exports = {}' }))).filter((f) => f.ruleId === SECURITY_HEADERS_RULE_ID);
    expect(out).toHaveLength(1);
    expect(out[0]!.headers).toHaveLength(6);
    expect(out[0]!.goodToHave).toBe(true);
  });

  it('headers set in a hosting config (vercel.json / firebase.json / _headers) count as set', async () => {
    const all = SECURITY_HEADERS.map((h) => `{ "key": "${h.label}", "value": "x" }`).join(',');
    for (const file of ['vercel.json', 'firebase.json', 'public/_headers']) {
      const ctx = makeRepoContext({ 'next.config.js': 'module.exports = {}', [file]: `{ "headers": [${all}] }` });
      expect((await nextConfig.run(ctx)).filter((f) => f.ruleId === SECURITY_HEADERS_RULE_ID), file).toHaveLength(0);
    }
  });

  it('Helmet counts as every header set', async () => {
    const ctx = makeRepoContext({ 'firebase.json': '{}', 'server.ts': "import helmet from 'helmet'; app.use(helmet());" });
    expect(await nextConfig.run(ctx)).toHaveLength(0);
  });

  it('a repo with no web app config is not judged', async () => {
    expect(await nextConfig.run(makeRepoContext({ 'src/index.ts': 'export const x = 1;' }))).toHaveLength(0);
  });
});

describe('grade: "Good to have" is a tiny, capped deduction', () => {
  it('missing all headers and nothing else is still an A', () => {
    const g = grade([headersFinding()]);
    expect(g.grade).toBe('A');
    expect(g.score).toBe(98);
  });

  it('several good-to-have findings together cost at most 2 points', () => {
    expect(grade([headersFinding(), { ...headersFinding(3), ruleId: 'OTHER_HARDENING' }]).score).toBe(98);
  });

  it('good-to-have alone can never pull a grade below B', () => {
    const core = [issue('medium'), issue('medium'), issue('medium'), issue('medium')]; // 100 - 24 = 76
    expect(grade(core).grade).toBe('B');
    const g = grade([...core, headersFinding()]);
    expect(g.score).toBe(75);
    expect(g.grade).toBe('B');
  });

  it('never moves a grade that is already below B', () => {
    const core = [issue('high'), issue('high')]; // 70 → C
    expect(grade([...core, headersFinding()])).toMatchObject({ grade: 'C', score: grade(core).score });
  });

  it('a real critical still sets the grade, unaffected by headers', () => {
    const core = [issue('critical')];
    expect(grade([...core, headersFinding()])).toMatchObject({ grade: grade(core).grade, score: grade(core).score });
    expect(['D', 'F']).toContain(grade(core).grade);
  });

  it('is counted apart from the severity counts', () => {
    const c = countBySeverity([headersFinding(), issue('low')]);
    expect(c.low).toBe(1);
    expect(c.goodToHave).toBe(1);
  });

  it('end to end: a bare live site gets one good-to-have finding and an A', async () => {
    const report = await runScan(makeHttpContext({ headers: {} }), { skipEngines: true });
    const gth = report.findings.filter((f) => f.goodToHave);
    expect(gth).toHaveLength(1);
    expect(report.findings.filter((f) => /^WEB_CONFIG_MISSING_/.test(f.ruleId))).toHaveLength(0);
    expect(report.grade).toBe('A');
  });
});
