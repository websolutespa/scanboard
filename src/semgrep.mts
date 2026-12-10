/**
 * Semgrep scan of the sources, in Docker (no local install): the registry rulesets below, on the files git sees.
 *
 *   scanboard tool semgrep                                 # the default rulesets
 *   scanboard tool semgrep --config p/javascript           # other rulesets instead (repeatable)
 *
 * Rulesets: semgrep.configs in scanboard.json (default p/default, p/security-audit, p/owasp-top-ten,
 * p/dockerfile). Semgrep picks the files: those git tracks or would track (so no .env, node_modules, .next or the data
 * folder), minus its default ignore list (which also skips test/).
 *
 * SEMGREP_APP_TOKEN (optional, from the environment, .env.local or .env): signs in to Semgrep, which also runs the
 * rules your account has access to. `semgrep scan` uploads nothing, with or without it. The token reaches the container
 * by name only (`-e SEMGREP_APP_TOKEN`), never on a command line, and the sources are mounted read-only.
 *
 * Output in <dataDir>/semgrep/: results.json (the findings, for `scanboard`; a hash of the matched code, never the
 * code itself), semgrep.json (Semgrep's own JSON) and results.sarif (for a SARIF viewer).
 * Exit code: 0 clean · 1 findings · 2 usage error or Docker not running · 3 Semgrep failed.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { createSteps, fmt } from './cli-steps.mjs';
import { codeKeys } from './code-key.mjs';
import { loadProjectOrExit, semgrepToken } from './config.mjs';
import type { SemgrepResults } from './findings.mjs';
import { byCodeUnit } from './text.mjs';

const project = loadProjectOrExit();
const DEFAULT_CONFIGS = project.config.semgrep.configs;
// the latest Semgrep, pulled on each run, like a base image built with --pull
const IMAGE = 'semgrep/semgrep';

const USAGE = `Usage: scanboard tool semgrep [--config <ruleset>]...

  --config <ruleset>   a registry ruleset (p/...) to run instead of the configured ones (repeatable)
                       configured: ${DEFAULT_CONFIGS.join(' ')}
  -h, --help`;

let args: { config?: string[]; help?: boolean };
try {
  args = parseArgs({ options: { config: { type: 'string', multiple: true }, help: { type: 'boolean', short: 'h' } } }).values;
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (args.help) {
  console.log(USAGE);
  process.exit(0);
}
const configs = args.config?.length ? args.config : DEFAULT_CONFIGS;
// a ruleset name, never anything Semgrep would read as an option or a local file outside the registry
const badConfig = configs.find((c) => !/^p\/[\w.-]+$/.test(c));
if (badConfig !== undefined) {
  console.error(`Not a registry ruleset: "${badConfig}" (use p/<name>, e.g. p/javascript).\n\n${USAGE}`);
  process.exit(2);
}

const { root } = project;
const out = project.dirs.semgrep;
const { log, step, elapsed } = createSteps(3);

/** SEMGREP_APP_TOKEN from the environment, else from .env.local or .env (config.mts semgrepToken). */
const token = (): string | undefined => semgrepToken(root)?.value;

// ---------- Semgrep's JSON (the fields used here)

interface RawResult {
  check_id: string;
  path: string;
  start: { line: number };
  end: { line: number };
  extra: {
    message: string;
    severity: string;
    fix?: string;
    metadata?: {
      cwe?: string | string[];
      owasp?: string | string[];
      confidence?: string;
      likelihood?: string;
      impact?: string;
      source?: string;
      shortlink?: string;
      'display-name'?: string;
    };
  };
}
interface Raw {
  version?: string;
  results: RawResult[];
  errors?: { rule_id?: string; path?: string; message?: string }[];
  paths?: { scanned?: string[] };
}

/**
 * Semgrep's errors, split: registry rules that need the paid Pro engine fail on every file they apply to (one error
 * per rule and file, hundreds of them), which says nothing about our code. The rest: the files it couldn't analyze.
 */
function splitErrors(errors: NonNullable<Raw['errors']>): { proOnlyRules: string[]; errorFiles: number } {
  const proOnly = new Set<string>();
  const files = new Set<string>();
  for (const e of errors) {
    if (e.rule_id && /only supported in the Pro engine/i.test(e.message ?? '')) proOnly.add(e.rule_id);
    else files.add(e.path ?? e.message ?? '?');
  }
  return { proOnlyRules: [...proOnly].sort(byCodeUnit), errorFiles: files.size };
}

const list = (v: string | string[] | undefined) => (v === undefined ? [] : Array.isArray(v) ? v : [v]);

/** Semgrep's JSON, slimmed: a hash of the matched code (code-key.mts) in place of the code. Same key signed in or not. */
function slim(raw: Raw, signedIn: boolean): SemgrepResults {
  const keyOf = codeKeys(root);
  return {
    semgrep: raw.version ?? '?',
    configs,
    signedIn,
    scanned: raw.paths?.scanned?.length ?? 0,
    ...splitErrors(raw.errors ?? []),
    results: raw.results.map((r) => {
      const m = r.extra.metadata ?? {};
      return {
        rule: r.check_id,
        severity: r.extra.severity,
        title: m['display-name'],
        message: r.extra.message,
        file: r.path,
        line: r.start.line,
        key: keyOf(r.check_id, r.path, r.start.line, r.end.line),
        cwe: list(m.cwe),
        owasp: list(m.owasp),
        confidence: m.confidence,
        likelihood: m.likelihood,
        impact: m.impact,
        url: m.source ?? m.shortlink,
        autofix: r.extra.fix !== undefined,
      };
    }),
  };
}

// ---------- main

if (spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], { encoding: 'utf8' }).status !== 0) {
  console.error('Docker is not running: Semgrep runs in a container (semgrep/semgrep).');
  process.exit(2);
}
mkdirSync(out, { recursive: true });
const rawPath = join(out, 'semgrep.json');
const sarifPath = join(out, 'results.sarif');
const resultsPath = join(out, 'results.json');
// a failed run must not leave the previous results looking current
for (const f of [rawPath, sarifPath, resultsPath]) rmSync(f, { force: true });

const tok = token();
log(`Semgrep scan · ${configs.join(' ')} · ${tok ? 'signed in (SEMGREP_APP_TOKEN)' : 'not signed in'}`);

step(`Pull ${IMAGE}`, () => {
  const r = spawnSync('docker', ['pull', '--quiet', IMAGE], { encoding: 'utf8' });
  // offline, or Docker Hub unreachable: the local copy, if any, still runs (the rulesets need the network anyway)
  log(r.status === 0 ? `  ${r.stdout.trim()}` : `  pull failed, using the local image if there is one: ${r.stderr.trim()}`);
});

step('Scan', () => {
  const dockerArgs = [
    'run',
    '--rm',
    '--mount',
    `type=bind,source=${root},target=/src,readonly`,
    '--mount',
    `type=bind,source=${out},target=/out`,
    ...(tok ? ['-e', 'SEMGREP_APP_TOKEN'] : []),
    IMAGE,
    'semgrep',
    'scan',
    ...configs.flatMap((c) => ['--config', c]),
    '--metrics=off',
    '--disable-version-check',
    '--json-output=/out/semgrep.json',
    '--sarif-output=/out/results.sarif',
    '--quiet', // the findings are listed below, from the JSON
  ];
  log(`$ docker ${dockerArgs.join(' ')}`);
  const env = { ...process.env, ...(tok ? { SEMGREP_APP_TOKEN: tok } : {}) };
  // stdout repeats the text report; stderr carries progress and errors
  const r = spawnSync('docker', dockerArgs, { cwd: root, env, stdio: ['ignore', 'ignore', 'inherit'] });
  if (r.status !== 0) {
    log(`✖ semgrep exited with ${r.status ?? r.signal ?? r.error?.message} after ${fmt(elapsed())}`);
    process.exit(3);
  }
  // exit 1 would read as findings
  if (!existsSync(rawPath)) {
    log(`✖ semgrep wrote no ${rawPath}`);
    process.exit(3);
  }
});

const results = step('Read results', () => {
  const s = slim(JSON.parse(readFileSync(rawPath, 'utf8')) as Raw, !!tok);
  writeFileSync(resultsPath, JSON.stringify(s, null, 2));
  return s;
});

console.log(
  `\n${results.results.length} finding(s) in ${results.scanned} files${results.errorFiles ? ` · ${results.errorFiles} file(s) not fully analyzed (see semgrep.json)` : ''}`,
);
if (results.proOnlyRules.length) console.log(`Not run, they need the Semgrep Pro engine: ${results.proOnlyRules.join(', ')}`);
for (const f of results.results) console.log(`  [${f.severity}] ${f.rule}\n    ${f.file}:${f.line}  ${f.message.split(/(?<=\.)\s/)[0]}`);
console.log(`\nOutput:\n  ${resultsPath}\n  ${sarifPath}   (a SARIF viewer shows the code)\n`);
log(`Done in ${fmt(elapsed())}`);
process.exit(results.results.length ? 1 : 0);
