import type { Rule, Finding, ScanContext } from '../../types.js';
import { SECURITY_HEADERS, securityHeadersFinding } from './security-headers.js';

/** Hosting configs that can set response headers (any of them counts as "configured here"). */
const HOSTING_HEADER_FILES = /(^|\/)(vercel\.json|netlify\.toml|_headers|firebase\.json)$/;
/** Code that sets headers at runtime: Next middleware, or a server's own header calls. */
const RUNTIME_HEADER_FILES = /(^|\/)(middleware|proxy|server|app|index)\.(ts|js|mjs|cjs)$/;

/**
 * White-box config review of next.config.*:
 *  - recommended security headers not set anywhere (one grouped "Good to have" finding),
 *  - wildcard CORS combined with credentials.
 */
export const nextConfig: Rule = {
  id: 'WEB_CONFIG_NEXTCONFIG',
  category: 'web_config',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const repo = ctx.repo;
    if (!repo) return [];

    const configPath = repo.files.find((f) => /(^|\/)next\.config\.(js|ts|mjs|cjs)$/.test(f));
    const out: Finding[] = [];

    // Wildcard CORS + credentials (scan config + any source).
    for (const path of repo.files) {
      if (!/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(path)) continue;
      const content = repo.readFile(path);
      if (!content) continue;
      // Tolerant of header-object formatting like `key:'…', value:'*'`.
      // Both must be in the SAME header block / options object, not anywhere in
      // the file (a public `*` route and a separate credentialed route are fine).
      const WILD = /access-control-allow-origin[\s\S]{0,40}?['"`]\*['"`]|\borigin\s*:\s*['"`]\*['"`]/gi;
      const CRED = /access-control-allow-credentials[\s\S]{0,40}?['"`]?true|\bcredentials\s*:\s*true/i;
      const together = [...content.matchAll(WILD)].some((m) => {
        const i = m.index ?? 0;
        return CRED.test(content.slice(Math.max(0, i - 250), i + 250));
      });
      if (together) {
        out.push({
          ruleId: 'WEB_CONFIG_CORS_WILDCARD_CREDENTIALS',
          category: 'web_config',
          severity: 'high',
          cwe: 'CWE-942',
          owasp: 'A05:2021',
          title: 'Your CORS policy lets any website make credentialed requests',
          whyItMatters: 'Allowing `*` origin together with credentials means any malicious site can call your API as your logged-in users.',
          location: { file: path },
          fix: 'Never combine `Access-Control-Allow-Origin: *` with credentials. Allowlist specific trusted origins instead.',
          fixPrompt: 'Fix this CORS configuration: replace the `*` origin with an explicit allowlist of trusted origins when credentials are enabled, or disable credentials.',
          confidence: 'high',
          mode: 'whitebox',
          source: 'native',
        });
      }
    }

    // Wildcard image host — no CVE needed. A wildcard hostname in
    // images.remotePatterns (or `domains: ['*']`) lets the Next.js image
    // optimizer be pointed at ANY host, which is both an SSRF vector and a
    // resource-exhaustion amplifier (attacker-chosen large images proxied
    // through your optimizer).
    if (configPath) {
      const content = repo.readFile(configPath) ?? '';
      const wildcardRemotePattern =
        /remotePatterns[\s\S]{0,400}?hostname\s*:\s*['"`]\*\*?['"`]/i.test(content) ||
        /images[\s\S]{0,300}?domains\s*:\s*\[[^\]]{0,160}?['"`]\*['"`]/i.test(content);
      if (wildcardRemotePattern) {
        out.push({
          ruleId: 'WEB_CONFIG_NEXT_IMAGE_WILDCARD',
          category: 'web_config',
          severity: 'medium',
          cwe: 'CWE-918',
          owasp: 'A10:2021',
          title: 'Your Next.js image optimizer accepts images from any host',
          whyItMatters:
            'A wildcard hostname in images.remotePatterns lets anyone make your server fetch and optimize images from arbitrary URLs — an SSRF path to internal services and a way to exhaust your CPU/memory with huge images.',
          evidence: 'images.remotePatterns hostname "**" (or domains: ["*"])',
          location: { file: configPath },
          fix: 'Replace the wildcard with an explicit allowlist of the exact hostnames you serve images from.',
          fixPrompt:
            'In next.config, change images.remotePatterns (or images.domains) from a wildcard host ("**"/"*") to an explicit allowlist of the specific hostnames your app loads images from.',
          confidence: 'high',
          mode: 'whitebox',
          source: 'native',
        });
      }
    }

    // Recommended security headers: only judged for a deployable web app (a
    // Next config or a hosting config), and a header counts as set if ANY
    // hosting config, middleware or server file names it (or Helmet is used,
    // which sends them all). One grouped low finding listing what's missing.
    const hostingFiles = repo.files.filter((f) => HOSTING_HEADER_FILES.test(f) && !/node_modules\//.test(f));
    if (configPath || hostingFiles.length) {
      const sources = [configPath, ...hostingFiles, ...repo.files.filter((f) => RUNTIME_HEADER_FILES.test(f) && !/node_modules\//.test(f))]
        .filter((f): f is string => !!f)
        .map((f) => (repo.readFile(f) ?? '').toLowerCase());
      const helmet = sources.some((c) => /\bhelmet\s*\(/.test(c));
      const missing = helmet ? [] : SECURITY_HEADERS.filter(
        (h) => !sources.some((c) => c.includes(h.header) || (h.header === 'x-frame-options' && c.includes('frame-ancestors'))),
      );
      const grouped = securityHeadersFinding(missing, { file: configPath ?? hostingFiles[0] }, 'whitebox');
      if (grouped) out.push(grouped);
    }

    return out;
  },
};
