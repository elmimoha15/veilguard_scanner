import type { Finding } from '../../types.js';

/**
 * The recommended security headers, as ONE grouped "Good to have" finding.
 * Missing headers are real but minor hardening, so they must never compete
 * with actual holes: one low finding per scan, however many are missing, with
 * the same rule id from URL and repo scans so a deep scan never shows both.
 */
export const SECURITY_HEADERS_RULE_ID = 'WEB_CONFIG_SECURITY_HEADERS';

export interface HeaderSpec {
  /** Lower-case response header name. */
  header: string;
  label: string;
  /** One plain-English line on what it stops. */
  stops: string;
  /** A safe starting value. */
  value: string;
  /** Positive-result title when the live site sends it. */
  pass: string;
}

export const SECURITY_HEADERS: HeaderSpec[] = [
  { header: 'content-security-policy', label: 'Content-Security-Policy', stops: 'Stops injected scripts from running on your pages.', value: "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'", pass: 'Content-Security-Policy is set' },
  { header: 'strict-transport-security', label: 'Strict-Transport-Security', stops: 'Makes browsers always use HTTPS, so nobody can downgrade a visit to plain HTTP.', value: 'max-age=63072000; includeSubDomains; preload', pass: 'HTTPS is enforced (HSTS)' },
  { header: 'x-frame-options', label: 'X-Frame-Options', stops: 'Stops your site being hidden inside another site to trick clicks.', value: 'DENY', pass: 'Clickjacking protection is on (X-Frame-Options)' },
  { header: 'x-content-type-options', label: 'X-Content-Type-Options', stops: 'Stops browsers guessing a file type and running an upload as a script.', value: 'nosniff', pass: 'MIME-sniffing protection is on' },
  { header: 'referrer-policy', label: 'Referrer-Policy', stops: 'Stops full page URLs (which can hold tokens or IDs) leaking to other sites.', value: 'strict-origin-when-cross-origin', pass: 'Referrer-Policy is set' },
  { header: 'permissions-policy', label: 'Permissions-Policy', stops: 'Stops embedded or injected code from using the camera, microphone or location.', value: 'camera=(), microphone=(), geolocation=()', pass: 'Permissions-Policy is set' },
];

/** Exact per-host fixes for just the missing headers (plain text: shown as-is in a monospace block). */
export function hostFixes(missing: HeaderSpec[]): string {
  const json = (indent: string) => missing.map((h) => `${indent}{ "key": "${h.label}", "value": "${h.value.replace(/"/g, '\\"')}" }`).join(',\n');
  const js = missing.map((h) => `        { key: '${h.label}', value: "${h.value.replace(/"/g, '\\"')}" },`).join('\n');
  return [
    'Next.js (next.config.js):',
    'module.exports = {',
    '  async headers() {',
    '    return [{',
    "      source: '/:path*',",
    '      headers: [',
    js,
    '      ],',
    '    }];',
    '  },',
    '};',
    '',
    'Vercel (vercel.json):',
    '{',
    '  "headers": [{',
    '    "source": "/(.*)",',
    '    "headers": [',
    json('      '),
    '    ]',
    '  }]',
    '}',
    '',
    'Netlify (public/_headers or static/_headers):',
    '/*',
    ...missing.map((h) => `  ${h.label}: ${h.value}`),
    '',
    'Firebase Hosting (firebase.json, inside "hosting"):',
    '"headers": [{',
    '  "source": "**",',
    '  "headers": [',
    json('    '),
    '  ]',
    '}]',
  ].join('\n');
}

/** The one grouped finding for a set of missing headers (empty set → none). */
export function securityHeadersFinding(missing: HeaderSpec[], where: { url?: string; file?: string }, mode: Finding['mode']): Finding | null {
  if (!missing.length) return null;
  const n = missing.length;
  return {
    ruleId: SECURITY_HEADERS_RULE_ID,
    category: 'web_config',
    severity: 'low',
    cwe: 'CWE-693',
    owasp: 'A05:2021',
    title: `Your site is missing ${n} recommended security ${n === 1 ? 'header' : 'headers'}`,
    whyItMatters: 'Browsers only apply these protections when your site sends the headers. They make some attacks harder if something else goes wrong, like an injected script or a lookalike page framing yours.',
    evidence: `missing: ${missing.map((h) => h.label).join(', ')}`,
    location: where,
    fix: [
      'Add these response headers on every route:',
      '',
      ...missing.map((h) => `- ${h.label}: ${h.stops}\n  Value: ${h.value}`),
      '',
      hostFixes(missing),
    ].join('\n'),
    fixPrompt: `Add these security response headers to every route of my app, using my hosting setup (Next.js headers(), vercel.json, Netlify _headers or firebase.json, whichever this project uses): ${missing.map((h) => `${h.label}: ${h.value}`).join('; ')}. If the Content-Security-Policy breaks scripts or styles the app needs, allow those sources explicitly rather than using unsafe-inline.`,
    confidence: 'high',
    goodToHave: true,
    headers: missing.map((h) => ({ name: h.label, stops: h.stops })),
    mode,
    source: 'native',
  };
}
