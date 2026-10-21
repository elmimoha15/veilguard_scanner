import type { Rule, Finding, ScanContext } from '../../types.js';
import { SECURITY_HEADERS, securityHeadersFinding } from './security-headers.js';

/** Black-box: which recommended security headers are missing from the live response. */
export const httpHeaders: Rule = {
  id: 'WEB_CONFIG_HEADERS_LIVE',
  category: 'web_config',
  mode: 'blackbox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const http = ctx.http;
    if (!http || !http.reachable) return [];
    const out: Finding[] = [];

    // CSP frame-ancestors is the modern replacement for X-Frame-Options.
    const frameAncestors = /frame-ancestors/i.test(http.headers['content-security-policy'] ?? '');
    const missing = SECURITY_HEADERS.filter((h) => {
      const present = h.header in http.headers || (h.header === 'x-frame-options' && frameAncestors);
      if (present) {
        // The header IS present: a positive result to show the user.
        ctx.reportPass?.({
          id: `PASS_WEB_CONFIG_${h.header.toUpperCase().replace(/-/g, '_')}`,
          category: 'web_config',
          title: h.pass,
          detail: `Your site sends the ${h.label} response header.`,
          mode: 'blackbox',
        });
      }
      return !present;
    });
    // All missing headers are ONE low "Good to have" finding, never one per header.
    const grouped = securityHeadersFinding(missing, { url: http.baseUrl }, 'blackbox');
    if (grouped) out.push(grouped);

    // Cookies without HttpOnly/Secure/SameSite.
    for (const cookie of http.cookies) {
      // Judge by the cookie NAME (not its value or attributes), and skip CSRF
      // tokens, which must be readable by scripts by design.
      const name = cookie.split('=')[0]!.trim().toLowerCase();
      const attrs = cookie.slice(cookie.indexOf(';') + 1).toLowerCase();
      const sessionLike = /(session|sess\b|auth|token|^sid$|_sid$|^jwt$)/.test(name) && !/csrf|xsrf/.test(name);
      if (sessionLike && (!/\bhttponly\b/.test(attrs) || !/\bsecure\b/.test(attrs))) {
        out.push({
          ruleId: 'WEB_CONFIG_WEAK_COOKIE',
          category: 'web_config',
          severity: 'medium',
          cwe: 'CWE-1004',
          title: 'A session cookie is missing HttpOnly/Secure flags',
          whyItMatters: 'Cookies without HttpOnly can be stolen by XSS; without Secure they can leak over plain HTTP.',
          evidence: cookie.split('=')[0],
          location: { url: http.baseUrl },
          fix: 'Set HttpOnly, Secure and SameSite on session cookies.',
          fixPrompt: 'Set the HttpOnly, Secure, and SameSite=Lax (or Strict) attributes on this session cookie.',
          confidence: 'medium',
          mode: 'blackbox',
          source: 'native',
        });
      }
    }

    return out;
  },
};
