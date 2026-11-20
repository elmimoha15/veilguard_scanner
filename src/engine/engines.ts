import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execa } from 'execa';
import { debug } from './helpers.js';

export interface EngineAvailability {
  opengrep: boolean;
  gitleaks: boolean;
  osvScanner: boolean;
}

/** Default per-engine wall-clock budget. Overridable so the worker can bound a
 *  big-repo scan well under the overall deep-scan timeout. */
export const DEFAULT_ENGINE_TIMEOUT_MS = 180_000; // 3 min

async function has(bin: string, args: string[] = ['--version'], timeoutMs = 5000): Promise<boolean> {
  try {
    await execa(bin, args, { timeout: timeoutMs });
    return true;
  } catch {
    return false;
  }
}

/**
 * Probe PATH for each optional engine. Never throws. Cached per process (the
 * installed tools don't change while it runs, and Opengrep alone takes seconds
 * to answer); a change to OPENGREP_BIN probes again.
 */
let cached: { key: string; result: Promise<EngineAvailability> } | null = null;
export function detectEngines(): Promise<EngineAvailability> {
  const key = opengrepBin();
  if (!cached || cached.key !== key) cached = { key, result: probeEngines() };
  return cached.result;
}

async function probeEngines(): Promise<EngineAvailability> {
  const [opengrep, gitleaks, osvScanner] = await Promise.all([
    // The Opengrep binary unpacks itself on every start (about 6 s).
    has(opengrepBin(), ['--version'], 30_000),
    has('gitleaks', ['version']),
    has('osv-scanner', ['--version']),
  ]);
  const result = { opengrep, gitleaks, osvScanner };
  debug('engine availability', result);
  return result;
}

/**
 * Run a command capturing stdout; returns null when it couldn't produce usable
 * output (spawn error or timeout). A non-zero exit is NOT treated as failure —
 * several of these tools exit non-zero precisely when they find something — so
 * stdout is still returned in that case. Timeouts/errors are logged so a failed
 * engine is visible, and the caller falls back to native-only results.
 */
export async function runEngine(
  bin: string,
  args: string[],
  cwd?: string,
  timeoutMs: number = DEFAULT_ENGINE_TIMEOUT_MS,
): Promise<string | null> {
  try {
    const result = await execa(bin, args, { cwd, timeout: timeoutMs, reject: false });
    if (result.timedOut) {
      debug(`${bin} timed out after ${timeoutMs}ms — skipping its findings`);
      return null;
    }
    if (result.failed && !result.stdout) {
      debug(`${bin} failed (exit ${result.exitCode}): ${result.stderr || result.shortMessage}`);
      return null;
    }
    return result.stdout;
  } catch (err) {
    // Spawn error (e.g. binary vanished between detect and run).
    debug(`${bin} failed to run`, (err as Error).message);
    return null;
  }
}

/* --- thin wrappers; parsing lives in normalize.ts --- */

export async function runGitleaks(repoRoot: string, timeoutMs?: number): Promise<string | null> {
  // `gitleaks git` walks full commit history; `gitleaks dir` scans the working
  // tree only. Pick by whether a repo (.git) is actually present — uploads and
  // shallow copies without history get the directory scan.
  const hasGit = existsSync(join(repoRoot, '.git'));
  // gitleaks writes its JSON report to a FILE; `/dev/stdout` is unreliable in
  // `git` mode (it silently drops the report), so use a real temp file and read
  // it back. `--exit-code 0` keeps a clean exit even when leaks are found.
  const reportDir = mkdtempSync(join(tmpdir(), 'veilguard-gitleaks-'));
  const reportPath = join(reportDir, 'report.json');
  const common = ['--no-banner', '--report-format', 'json', '--report-path', reportPath, '--exit-code', '0'];
  const args = hasGit ? ['git', repoRoot, ...common] : ['dir', repoRoot, ...common];
  try {
    const result = await execa('gitleaks', args, {
      timeout: timeoutMs ?? DEFAULT_ENGINE_TIMEOUT_MS,
      reject: false,
    });
    if (result.timedOut) {
      debug(`gitleaks timed out after ${timeoutMs ?? DEFAULT_ENGINE_TIMEOUT_MS}ms — skipping its findings`);
      return null;
    }
    return readFileSync(reportPath, 'utf8');
  } catch (err) {
    debug('gitleaks failed to run', (err as Error).message);
    return null;
  } finally {
    rmSync(reportDir, { recursive: true, force: true });
  }
}

/** The Opengrep binary: OPENGREP_BIN when set (tests, local dev), else `opengrep` on PATH. */
export function opengrepBin(): string {
  return process.env.OPENGREP_BIN || 'opengrep';
}

/**
 * Opengrep (LGPL-2.1, run unmodified as a separate program) with OUR rule pack
 * only: a local --config folder, never a registry or `auto`, and no version
 * check, so it makes no network requests. Bounded per file and overall.
 */
export async function runOpengrep(repoRoot: string, rulesDir: string, timeoutMs?: number): Promise<string | null> {
  const args = [
    'scan', '--config', rulesDir, '--json', '--quiet', '--disable-version-check',
    '--timeout', '10', '--max-target-bytes', '1000000',
    ...['node_modules', 'dist', 'build', '.next', 'out', 'coverage', 'vendor'].flatMap((d) => ['--exclude', d]),
    repoRoot,
  ];
  return runEngine(opengrepBin(), args, undefined, timeoutMs);
}

export async function runOsvScanner(repoRoot: string, timeoutMs?: number): Promise<string | null> {
  return runEngine('osv-scanner', ['--format', 'json', '--recursive', repoRoot], undefined, timeoutMs);
}
