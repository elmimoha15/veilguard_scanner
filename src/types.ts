import { z } from 'zod';

/* -------------------------------------------------------------------------- */
/* Enums                                                                       */
/* -------------------------------------------------------------------------- */

export const CategorySchema = z.enum([
  'secrets',
  'database',
  'auth',
  'injection',
  'api_webhooks',
  'web_config',
  'dependencies',
  'ai_specific',
  'platform',
  'business_logic',
]);
export type Category = z.infer<typeof CategorySchema>;

export const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info']);
export type Severity = z.infer<typeof SeveritySchema>;

export const ConfidenceSchema = z.enum(['high', 'medium', 'low']);
export type Confidence = z.infer<typeof ConfidenceSchema>;

export const ModeSchema = z.enum(['blackbox', 'whitebox']);
export type Mode = z.infer<typeof ModeSchema>;

/* -------------------------------------------------------------------------- */
/* Finding                                                                     */
/* -------------------------------------------------------------------------- */

export const LocationSchema = z.object({
  file: z.string().optional(),
  line: z.number().int().optional(),
  url: z.string().optional(),
});
export type Location = z.infer<typeof LocationSchema>;

export const FindingSchema = z.object({
  /** Stable id, e.g. "SECRETS_STRIPE_SECRET_KEY". */
  ruleId: z.string(),
  category: CategorySchema,
  severity: SeveritySchema,
  cwe: z.string().optional(),
  owasp: z.string().optional(),
  /** Plain-English, founder-friendly title. */
  title: z.string(),
  /** One plain sentence of real-world impact. */
  whyItMatters: z.string(),
  /** REDACTED snippet or matched indicator — never a full secret. */
  evidence: z.string().optional(),
  location: LocationSchema.optional(),
  /** Concrete fix (code / SQL / steps). */
  fix: z.string().optional(),
  /** Copy-paste prompt the user can hand to their AI tool. */
  fixPrompt: z.string().optional(),
  confidence: ConfidenceSchema,
  /**
   * The severity this would have if confirmed. Set when a low/medium-confidence
   * finding is calibrated down (see engine/calibrate.ts), so the UI can say
   * "if this is real, it's high" without letting an unproven match grade as one.
   */
  potentialSeverity: SeveritySchema.optional(),
  /** For low-confidence findings: a concrete step to check whether it's real. */
  verifyHint: z.string().optional(),
  /**
   * Extra hardening, not a hole (e.g. missing security headers). Shown in a
   * collapsed "Good to have" section, kept out of every urgent list and alert,
   * and graded so it alone can never pull a grade below B.
   */
  goodToHave: z.boolean().optional(),
  /**
   * Credit for third-party data shown with this finding (e.g. the advisory
   * database a dependency finding comes from). Shown next to the finding in the
   * app and PDF, as the data's license asks.
   */
  credit: z.string().optional(),
  /**
   * For the grouped security-headers finding: each missing header and what it
   * stops. Public (no fix content); the values and host snippets live in `fix`.
   */
  headers: z.array(z.object({ name: z.string(), stops: z.string() })).optional(),
  mode: ModeSchema,
  /** Where this finding came from: our own engine, or an external tool. */
  source: z.enum(['native', 'semgrep', 'opengrep', 'gitleaks', 'osv-scanner', 'splinter', 'firebase-rules-linter', 'nuclei']).default('native'),
});
export type Finding = z.infer<typeof FindingSchema>;

/* -------------------------------------------------------------------------- */
/* Passed check — a security practice the app got RIGHT (positive result).     */
/* Carries no severity/fix and never affects the score; it's shown to the user */
/* as "what's solid". Only reported when a rule actually evaluated the check.   */
/* -------------------------------------------------------------------------- */

export const PassedCheckSchema = z.object({
  /** Stable id, e.g. "PASS_WEB_CONFIG_CONTENT_SECURITY_POLICY". */
  id: z.string(),
  category: CategorySchema,
  /** Plain-English, founder-friendly name of the good practice. */
  title: z.string(),
  /** One short sentence on what was verified. */
  detail: z.string().optional(),
  mode: ModeSchema,
});
export type PassedCheck = z.infer<typeof PassedCheckSchema>;

/* -------------------------------------------------------------------------- */
/* Report                                                                      */
/* -------------------------------------------------------------------------- */

export const GradeSchema = z.enum(['A', 'B', 'C', 'D', 'F']);
export type Grade = z.infer<typeof GradeSchema>;

export const CountsSchema = z.object({
  critical: z.number().int(),
  high: z.number().int(),
  medium: z.number().int(),
  low: z.number().int(),
  info: z.number().int(),
  passed: z.number().int(),
  /** "Good to have" hardening findings, counted apart from the severities above. */
  goodToHave: z.number().int().optional(),
});
export type Counts = z.infer<typeof CountsSchema>;

export const TargetSchema = z.object({
  type: z.enum(['url', 'repo']),
  value: z.string(),
});
export type Target = z.infer<typeof TargetSchema>;

export const ScanReportSchema = z.object({
  target: TargetSchema,
  startedAt: z.string(),
  finishedAt: z.string(),
  grade: GradeSchema,
  score: z.number().int(),
  counts: CountsSchema,
  findings: z.array(FindingSchema),
  /** Security checks the app passed (positive results). Never affects the grade. */
  passed: z.array(PassedCheckSchema),
  /** Plain-English notes about how the scan ran (e.g. coverage gaps). Never affect the grade. */
  notes: z.array(z.string()).optional(),
  engines: z.object({
    opengrep: z.boolean(),
    gitleaks: z.boolean(),
    osvScanner: z.boolean(),
  }),
});
export type ScanReport = z.infer<typeof ScanReportSchema>;

/* -------------------------------------------------------------------------- */
/* Scan context (input to rules) — not zod-validated (contains functions).     */
/* -------------------------------------------------------------------------- */

export interface JsBundle {
  url: string;
  content: string;
}

export interface HttpArtifacts {
  baseUrl: string;
  reachable: boolean;
  status?: number;
  homepageHtml: string;
  headers: Record<string, string>;
  jsBundles: JsBundle[];
  cookies: string[];
}

export interface DiscoveredConfig {
  supabaseUrl?: string;
  supabaseAnonKey?: string;
  firebaseConfig?: Record<string, string>;
}

export interface RepoArtifacts {
  root: string;
  files: string[];
  readFile: (path: string) => string | null;
  sqlFiles: string[];
  envFiles: string[];
  packageManifest: PackageManifest | null;
  lockfiles: string[];
  /** Parse a JS/TS/JSX file into a Babel AST (cached). Null on parse failure. */
  astFor: (path: string) => BabelFile | null;
}

export interface PackageManifest {
  path: string;
  raw: Record<string, unknown>;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
  allDeps: Record<string, string>;
}

/** Minimal shape we consume from @babel/parser output — kept loose on purpose. */
export interface BabelFile {
  path: string;
  content: string;
  ast: any;
}

export interface Helpers {
  httpGet: (
    url: string,
    // Read-only by design: rules can set headers and a short timeout, but not
    // the method or a body — so a rule physically cannot issue a write.
    opts?: { headers?: Record<string, string>; timeoutMs?: number },
  ) => Promise<{ status: number; headers: Record<string, string>; body: string } | null>;
  /** Scan text for a regex, returning matches with 1-based line numbers. */
  safeRegexScan: (
    text: string,
    re: RegExp,
  ) => { match: string; line: number; index: number; groups: (string | undefined)[] }[];
  /** Redact a secret so only a short prefix/suffix remains. */
  redact: (value: string) => string;
  /** Shannon entropy (bits per char) of a string. */
  entropy: (value: string) => number;
  /** debug logger, gated on --debug */
  debug: (...args: unknown[]) => void;
}

export interface ScanContext {
  target: Target;
  http?: HttpArtifacts;
  discovered?: DiscoveredConfig;
  repo?: RepoArtifacts;
  helpers: Helpers;
  /**
   * Report a security check the app PASSED. Provided by the runner; rules call it
   * only when they actually evaluated the check (never on an early-return / no
   * data). Optional so callers/tests that don't set it still type-check.
   */
  reportPass?: (check: PassedCheck) => void;
}

/* -------------------------------------------------------------------------- */
/* Rule                                                                        */
/* -------------------------------------------------------------------------- */

export interface Rule {
  id: string;
  category: Category;
  mode: 'blackbox' | 'whitebox' | 'both';
  /**
   * Sends requests to the app's DATABASE (not just the website). Such rules never
   * run unless the caller opts in with `allowLiveDatabaseProbes`; the free scan
   * only checks what the site publicly serves.
   */
  probesLiveDatabase?: boolean;
  run(ctx: ScanContext): Promise<Finding[]>;
}
