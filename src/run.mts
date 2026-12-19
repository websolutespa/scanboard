/**
 * Every security check in one run, and one report of what they found.
 *
 *   scanboard                       # the configured checks (default all eight: audit, eol, image, secrets, iac, semgrep, codeql, sonarqube)
 *   scanboard audit image           # some of them (the others keep their last result in the report)
 *   scanboard --build               # rebuild the Docker images first (the image check and the image secret scan read them)
 *   scanboard --report-only         # no scan: rebuild the report from the last results (after editing suppressions)
 *   scanboard --open                # then open report.html and assessment.html in the browser (also with --report-only)
 *   scanboard --fail-on high        # exit 1 only for open findings of that severity or above
 *   scanboard --fail-on exploited   # exit 1 only for the ones known to be exploited (KEV); high,exploited: either
 *   scanboard --save-baseline       # accept the current findings: --baseline then counts only the others
 *   scanboard --baseline            # exit 1 only for open findings not in the baseline (a pre-push hook)
 *
 *   audit    pnpm, npm, yarn, bun, pip-audit, dotnet, composer: known vulnerabilities in the dependencies (production and dev, told apart);
 *            retire.js's signatures (libraries.mts): front-end libraries no lockfile lists, copied into the repository
 *            or loaded from a CDN by a page
 *   eol      endoflife.date (eol.mts): runtimes, frameworks and images past their end of life
 *   image    Docker Scout (when installed) and Trivy (trivy.mts) on the image, at the same time: CVEs in its OS
 *            packages and the npm, PyPI or NuGet packages it ships, as one list (mergeImageScans)
 *   secrets  gitleaks (gitleaks.mts): git history, working tree and image, including own .env values
 *   iac      Trivy's `config` (trivy.mts): misconfigurations in Dockerfiles, Kubernetes, Helm, Terraform… in Docker,
 *            with its built-in checks and no network
 *   semgrep  Semgrep registry rulesets on the sources, in Docker (semgrep.mts)
 *   codeql   CodeQL security-extended queries on the sources (codeql.mts; reuses the database when unchanged)
 *   sonarqube  code quality: SonarQube's issues and measures (sonarqube.mts); its security issues are security findings
 *
 * Settings: scanboard.json (src/config.mts). The checks run in parallel (with --build, image and secrets wait for
 * the image), each one's output in its own log.
 *
 * Output in <dataDir>/security/:
 *   report.md        every check's status and every open finding, most urgent first, with its fix; rewritten when
 *                    each check starts and ends, so a running check shows as such
 *   report.html      the same in a page with filters, links that open VS Code at the line, and copyable suppression
 *                    entries (src/report-html.mts); reloads itself while a check runs
 *   findings.json    the same, for scripts and the scanboard-fix skill
 *   findings.sarif   the same as SARIF 2.1.0 (src/sarif.mts), for GitHub code scanning or a SARIF viewer
 *   assessment.html, assessment.md, assessment.cdx.json   the assessment for stakeholders and its CycloneDX VDR
 *                    (src/assessment-write.mts), from findings.json, at the end of the run (not while checks run)
 *   baseline.json    the findings accepted with --save-baseline (src/changes.mts)
 *   checks/<check>.json   each check's last result: a run of some checks keeps the others' results
 *   checks/<check>.running.json   while a check runs: this run's process ID and the start time
 *   checks/<check>.known.json     what the check found at its previous run: the reports mark new and fixed findings
 *   logs/<check>.log  each check's output, from its last run (and logs/build.log for --build; build-<image>.log for
 *                     each image after the first)
 *
 * Every finding has a stable ID (`codeql-1a2b3c4d`). An accepted finding goes in "suppressions" in scanboard.json with
 * its ID and a reason (and optionally an expiry date): it moves to the report's Suppressed section. A secret that must be
 * rotated can't be suppressed.
 *
 * Exit code: 0 no open findings · 1 open findings (with --fail-on and --baseline: those they count) · 2 a check that
 * was asked for failed or was already running in another process, the build failed, a usage error, or with --fail-on
 * exploited a vulnerability whose check didn't read KEV (it can't be told whether it counts). Code quality
 * findings (sonarqube) never count: they have a section of their own in the reports.
 */
import {
  spawn,
  spawnSync,
  type ChildProcessByStdio,
  type SpawnOptionsWithStdioTuple,
  type StdioNull,
  type StdioPipe,
} from 'node:child_process';
import {
  closeSync,
  existsSync,
  createWriteStream,
  fstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
  type WriteStream,
} from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import type { Readable } from 'node:stream';
import { parseArgs } from 'node:util';
import { readFindingsFile, writeAssessment, type AssessmentFiles } from './assessment-write.mjs';
import { fmt, openInBrowser } from './cli-steps.mjs';
import { CODEQL_LANGUAGES, codeqlLanguages, type CodeqlLanguage } from './codeql-languages.mjs';
import { loadFindings } from './codeql-report.mjs';
import {
  CONFIG_FILE,
  imageSlug,
  loadProjectOrExit,
  projectDir,
  RENAMED_CHECKS,
  nodeManifests,
  repositoryFiles,
  scannedImages,
  scannerArgs,
  wordpressCore,
  type ProjectSpec,
} from './config.mjs';
import { collectPins, evaluatePins, loadCatalogue } from './eol.mjs';
import { loadSignatures, MAX_BYTES, PAGE_FILE, scanFiles, SCRIPT_FILE } from './libraries.mjs';
import { nodePosture, type Pm } from './posture.mjs';
import {
  dotnetProduction,
  fromInstalled,
  fromRegistries,
  nodeProduction,
  npmRegistries,
  phpProduction,
  pythonProduction,
} from './licence-sources.mjs';
import type { PackageLicence } from './licences.mjs';
import { siteSummary, wordpressSite } from './wordpress.mjs';
import {
  applyEscalations,
  applySuppressions,
  isLicence,
  isQuality,
  isSecurity,
  KEV_NOTE,
  isQualityCheck,
  sides,
  byPriority,
  CHECKS,
  fromAudit,
  fromBulkAudit,
  fromLicences,
  bulkKey,
  mergeAudit,
  type PythonSource,
  type AuditPart,
  fromCodeql,
  fromGitleaks,
  fromScout,
  fromIac,
  fromTrivy,
  mergeImageFindings,
  mergeImageScans,
  type ImageScanner,
  fromComposerAudit,
  fromDotnetAudit,
  fromEol,
  fromLibraries,
  fromPosture,
  fromNpmAudit,
  fromPipAudit,
  fromSemgrep,
  fromSonarqube,
  newIds,
  renderReport,
  SEVERITIES,
  type AuditReport,
  type Check,
  type CheckResult,
  type GitleaksResults,
  type KnownFindings,
  type SecurityFinding,
  type Severity,
  type ScoutSarif,
  type SemgrepResults,
  type Escalation,
  type SuppressionCheck,
} from './findings.mjs';
import { checkComposerReport, composerAdvisories, ghsaOf, lockedPackages, type ComposerJson, type ComposerLock } from './composer.mjs';
import { dotnetVulnerabilities, isTestProject, type DotnetListReport } from './dotnet.mjs';
import { compareRuns, countedForExit, knownFromResult, notCheckedForKev, saveBaseline, type Baseline, type ExitRule } from './changes.mjs';
import { checkNpmReport, npmAdvisories, type NpmAuditReport, type PackageLock } from './npm.mjs';
import { addExploitData, loadFeeds, type ExploitFeeds } from './exploit.mjs';
import { lookupOsv } from './osv.mjs';
import { bunAdvisories, bunLockGraph, checkBunReport, parseBunLock, type BunLock } from './bun.mjs';
import { yarnBerryAdvisories, yarnBerryGraph, yarnClassicReport, yarnNpm6Report } from './yarn.mjs';
import { baseFiles, basePackages, baseVulnerabilities, compareWithBase, finalBase, releaseOf, type BaseComparison } from './base-image.mjs';
import {
  checkTrivyReport,
  composeLine,
  iacKinds,
  IAC_KIND,
  IAC_SCANNERS,
  TRIVY_CACHE_VOLUME,
  TRIVY_IMAGE,
  TRIVY_VERSION,
  trivyOs,
  type TrivyReport,
} from './trivy.mjs';
import { codeKeys } from './code-key.mjs';
import {
  isDevRequirements,
  normalizeName,
  parsePinned,
  parsePipfileLock,
  pyprojectInfo,
  toRequirements,
  type Pinned,
  type PipAuditReport,
} from './python.mjs';
import { owaspOf } from './owasp.mjs';
import { renderHtmlReport } from './report-html.mjs';
import type { SonarqubeResults } from './sonarqube-server.mjs';
import { toSarif } from './sarif.mjs';
import { byCodeUnit } from './text.mjs';

const USAGE = `Usage: scanboard [audit] [eol] [image] [secrets] [iac] [semgrep] [codeql] [sonarqube] [--build] [--image <name>]... [--report-only] [--open]
                 [--fail-on <severity|exploited>] [--baseline] [--save-baseline] [--data-dir <folder> | --tmp]

  audit | eol | image | secrets | iac | semgrep | codeql | sonarqube
                   the checks to run (default: "checks" in scanboard.json, or all of them)
  --build          rebuild the Docker images first (docker build --pull, with "image" from scanboard.json)
  --image <name>   an image for the image check and the image secret scan, in place of the configured ones (repeatable;
                   default: the names in "image", or <folder>:latest, or <folder>:local when only that exists);
                   with --build, the one configured image is tagged with it
  --report-only    run nothing: rebuild the reports, findings.json and the assessment from the last results
  --open           open report.html and assessment.html in the browser at the end
  --fail-on <sev>  exit 1 only for open findings of this severity or above: critical, high, medium, low, note (default);
                   exploited: only for the ones known to be exploited (in CISA's KEV catalogue), whatever their
                   severity; both, with a comma (high,exploited): for either
  --baseline       exit 1 only for open findings not in the baseline (a pre-push hook: the backlog doesn't block)
  --save-baseline  accept the current findings as the baseline, at the end (with --report-only: from the last results)
  --data-dir <folder>
                   all output there, in place of dataDir (.scanboard); outside the project, nothing in it changes: no
                   init, no config, nothing to git-ignore. Every command takes it, init excepted
  --tmp            --data-dir in the temporary folder: %TEMP%\\scanboard\\<folder>-<hash> on Windows,
                   $TMPDIR/scanboard/<folder>-<hash> (or /tmp/…) elsewhere: the project's folder name and 6 hex digits
                   of its full path, the same at each run
  -h, --help
  -v, --version    scanboard's version

Other commands: scanboard init · scanboard doctor · scanboard sbom · scanboard assessment · scanboard notify · scanboard tool <gitleaks|semgrep|codeql|sonarqube> [options]`;

let parsed: {
  values: {
    build?: boolean;
    image?: string[];
    'report-only'?: boolean;
    open?: boolean;
    'fail-on'?: string;
    baseline?: boolean;
    'save-baseline'?: boolean;
    help?: boolean;
  };
  positionals: string[];
};
try {
  parsed = parseArgs({
    options: {
      build: { type: 'boolean' },
      image: { type: 'string', multiple: true },
      'report-only': { type: 'boolean' },
      open: { type: 'boolean' },
      'fail-on': { type: 'string' },
      baseline: { type: 'boolean' },
      'save-baseline': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
    allowPositionals: true,
  });
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
const { values: opts, positionals } = parsed;
if (opts.help) {
  console.log(USAGE);
  process.exit(0);
}
const unknown = positionals.find((p) => !CHECKS.includes(p as Check));
if (unknown !== undefined) {
  const renamed = RENAMED_CHECKS[unknown];
  console.error(
    renamed
      ? `"${unknown}" is now part of "${renamed}", which runs Docker Scout and Trivy on the image: scanboard ${renamed}`
      : `Unknown check "${unknown}": use ${CHECKS.join(', ')}.\n\n${USAGE}`,
  );
  process.exit(2);
}
// --fail-on: a severity, "exploited", or both with a comma
const failOnParts = (opts['fail-on'] ?? 'note')
  .toLowerCase()
  .split(',')
  .map((p) => p.trim());
const failOnExploited = failOnParts.includes('exploited');
const failOnSeverities = failOnParts.filter((p) => p !== 'exploited');
if (failOnSeverities.length > 1 || failOnSeverities.some((p) => !SEVERITIES.includes(p as Severity)) || failOnParts.length > 2) {
  console.error(`--fail-on takes a severity: ${SEVERITIES.join(', ')}; or exploited; or both with a comma (high,exploited).\n\n${USAGE}`);
  process.exit(2);
}
/** the lowest severity that counts; none with "exploited" alone */
const failOn = failOnSeverities[0] as Severity | undefined;
const reportOnly = !!opts['report-only'];
if (reportOnly && (positionals.length || opts.build)) {
  console.error('--report-only runs nothing: drop the checks and --build, or drop --report-only.');
  process.exit(2);
}
const project = loadProjectOrExit();
const explicit = positionals.length > 0;
const selected: Check[] = reportOnly ? [] : explicit ? CHECKS.filter((c) => positionals.includes(c)) : [...project.config.checks];

const { root } = project;
const out = project.dirs.security;
/** scanboard's own Trivy checks and the schemas they select files by (rules/, shipped in the package next to dist/) */
const RULES_DIR = join(import.meta.dirname, '..', 'rules');
const checksDir = join(out, 'checks');
const logsDir = join(out, 'logs');
const areas = project.config.areas;
const rel = (p: string) => relative(root, p).replace(/\\/g, '/');

const needsImage = selected.includes('image') || selected.includes('secrets');
if (opts.build && needsImage && opts.image && (opts.image.length > 1 || project.images.length > 1)) {
  console.error('--build with --image tags the one image in scanboard.json with that name: give one --image, or drop it.');
  process.exit(2);
}
// --build builds each image (named in "image", or <folder>:latest); without it, the images there (scannedImages).
// Changed if a build fails.
let imageNames: string[] = opts.image ?? (opts.build || !needsImage ? project.images.map((i) => i.name) : scannedImages(project));
const t0 = performance.now();
const elapsed = () => performance.now() - t0;
function log(msg: string) {
  const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
  console.log(`[${time} +${fmt(elapsed())}] ${msg}`);
}

// ---------- processes: asynchronous, so the checks run side by side; each one's output goes to its own log

interface Ran {
  status: number | null;
  out: string;
  err: string;
}

interface Output {
  logFile?: WriteStream;
  keepOut?: boolean;
  /** where to run it (default: the repository root) */
  cwd?: string;
}
const spawnOptions: SpawnOptionsWithStdioTuple<StdioNull, StdioPipe, StdioPipe> = {
  cwd: root,
  stdio: ['ignore', 'pipe', 'pipe'],
  windowsHide: true,
};

/**
 * A started process's outcome. Both streams go to `logFile` when given; stdout is also kept (pnpm audit answers in
 * JSON) unless `keepOut` is false, for the chatty scanner scripts.
 */
function collect(child: ChildProcessByStdio<null, Readable, Readable>, o: Output): Promise<Ran> {
  return new Promise((done) => {
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    child.stdout.on('data', (d: Buffer) => {
      if (o.keepOut !== false) outChunks.push(d);
      o.logFile?.write(d);
    });
    child.stderr.on('data', (d: Buffer) => {
      errChunks.push(d);
      o.logFile?.write(d);
    });
    const text = (chunks: Buffer[]) => Buffer.concat(chunks).toString('utf8').trim();
    child.on('error', (e) => done({ status: null, out: '', err: e.message }));
    child.on('close', (status) => done({ status, out: text(outChunks), err: text(errChunks) }));
  });
}
/** A command, never through a shell. */
const run = (cmd: string, args: string[], o: Output = {}) => collect(spawn(cmd, args, { ...spawnOptions, cwd: o.cwd ?? root }), o);
/** One of this folder's scanner scripts, in its own process (they call process.exit), output to the check's log. */
const script = (name: string, args: string[], logFile: WriteStream) =>
  run(process.execPath, [...scannerArgs(name), ...args], { logFile, keepOut: false });
/**
 * pnpm itself: the copy running this script when started by pnpm, else the one on PATH. On Windows that one is a
 * .cmd, which only cmd.exe can start: the only command run through a shell, with fixed arguments, so it has its own
 * spawn call and `run` never goes through a shell. npm_execpath is pnpm's only when pnpm started us: `npx` and
 * `npm exec` set it to npm's own CLI, which must never stand in for pnpm (its audit doesn't read pnpm-lock.yaml).
 */
function pnpm(args: string[], logFile?: WriteStream, cwd = root) {
  const execPath = process.env.npm_execpath;
  const isPnpm = !!execPath && /pnpm/i.test(`${basename(dirname(dirname(execPath)))}/${basename(execPath)}`);
  if (execPath && isPnpm && /\.[cm]?js$/.test(execPath)) return run(process.execPath, [execPath, ...args], { logFile, cwd });
  // pnpm 11+'s native binary (pnpm-native.exe…): run it as it is
  if (execPath && isPnpm && /pnpm[\w.-]*(\.exe)?$/i.test(basename(execPath)) && !/\.[cm]?js$/.test(execPath))
    return run(execPath, args, { logFile, cwd });
  if (process.platform !== 'win32') return run('pnpm', args, { logFile, cwd });
  return collect(spawn('cmd.exe', ['/d', '/s', '/c', 'pnpm', ...args], { ...spawnOptions, cwd }), { logFile });
}
/**
 * npm: the CLI running this script when started by npm (`npm run`, `npx`, `npm exec` set npm_execpath to its
 * npm-cli.js), else the one on PATH, through cmd.exe on Windows (a .cmd), as pnpm.
 */
function npm(args: string[], logFile?: WriteStream, cwd = root) {
  const execPath = process.env.npm_execpath;
  if (execPath && /[\\/]npm[\\/]bin[\\/]npm-cli\.js$/i.test(execPath)) return run(process.execPath, [execPath, ...args], { logFile, cwd });
  if (process.platform !== 'win32') return run('npm', args, { logFile, cwd });
  return collect(spawn('cmd.exe', ['/d', '/s', '/c', 'npm', ...args], { ...spawnOptions, cwd }), { logFile });
}
/**
 * yarn on PATH (on Windows a .cmd, through cmd.exe as pnpm). Corepack may download the version the project's
 * packageManager names: without asking, since nothing reads the prompt. Yarn 2+'s telemetry off.
 */
function yarn(args: string[], logFile?: WriteStream, cwd = root) {
  const env = { ...process.env, COREPACK_ENABLE_DOWNLOAD_PROMPT: '0', YARN_ENABLE_TELEMETRY: '0' };
  if (process.platform !== 'win32') return collect(spawn('yarn', args, { ...spawnOptions, cwd, env }), { logFile });
  return collect(spawn('cmd.exe', ['/d', '/s', '/c', 'yarn', ...args], { ...spawnOptions, cwd, env }), { logFile });
}
/** bun on PATH (bun.exe, or npm's bun.cmd on Windows: through cmd.exe, as pnpm) */
function bun(args: string[], logFile?: WriteStream, cwd = root) {
  if (process.platform !== 'win32') return run('bun', args, { logFile, cwd });
  return collect(spawn('cmd.exe', ['/d', '/s', '/c', 'bun', ...args], { ...spawnOptions, cwd }), { logFile });
}
/** Composer on PATH; on Windows its installer's composer.bat, which only cmd.exe starts (fixed arguments, as pnpm). */
function composer(args: string[], logFile?: WriteStream, cwd = root) {
  if (process.platform !== 'win32') return run('composer', args, { logFile, cwd });
  return collect(spawn('cmd.exe', ['/d', '/s', '/c', 'composer', ...args], { ...spawnOptions, cwd }), { logFile });
}
/** Quick commands whose answer is needed before going on (git, docker inspect): blocking is fine. */
function runSync(cmd: string, args: string[]) {
  const r = spawnSync(cmd, args, { cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  return { status: r.status, out: r.stdout?.trim() ?? '', err: (r.stderr || r.error?.message || '').trim() };
}
const git = (args: string[]) => {
  const r = runSync('git', args);
  return r.status === 0 ? r.out : undefined;
};
const tail = (s: string, lines = 5) => s.split(/\r?\n/).filter(Boolean).slice(-lines).join(' / ');

const commit = git(['rev-parse', '--short', 'HEAD']);
const dirty = !!git(['status', '--porcelain']);
const branch = git(['branch', '--show-current']);

// ---------- the checks

type Outcome = Omit<CheckResult, 'check' | 'ranAt' | 'commit' | 'dirty' | 'ms'>;

/** A missing prerequisite: skipped when running everything, an error when this check was asked for by name. */
const unavailable = (reason: string, target: string): Outcome => ({
  status: explicit ? 'error' : 'skipped',
  reason,
  target,
  findings: [],
});
const withFindings = (o: Omit<Outcome, 'status'>): Outcome => ({ ...o, status: o.findings.length ? 'findings' : 'clean' });

/**
 * A scanner script's results, written by this run: the ones an earlier run left are removed before it starts
 * (`clearResults`), so one that writes none can't pass them off as its own. Not by their time: a coarse file-system clock
 * would need a tolerance, and results a moment old would pass.
 */
const clearResults = (...paths: string[]) => {
  for (const p of paths) rmSync(p, { force: true });
};
/** The file's text, undefined when it isn't there. */
function readIfThere(path: string): string | undefined {
  try {
    return readFileSync(path, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw e;
  }
}
/** Why a scanner script gave no usable exit code: it didn't start, or it failed. */
const scriptFailed = (what: string, r: { status: number | null; err: string }) =>
  r.status === null ? `the ${what} scan didn't start: ${tail(r.err)}` : `the ${what} scan exited with ${r.status}`;

/** The image checks' images, in words: what they read before it's known which are there. */
const imagesNamed = () => imageNames.map((n) => `image \`${n}\``).join('; ');

/**
 * The images to scan that are there, each with what the target says of it, and the ones that aren't: scanned without
 * them, as the target says. Not one there: the check can't run.
 */
function imagesState(): { ok: true; ready: { name: string; target: string }[]; missing: string[] } | { ok: false; reason: string } {
  if (runSync('docker', ['version', '--format', '{{.Server.Version}}']).status !== 0) return { ok: false, reason: 'Docker is not running' };
  const ready: { name: string; target: string }[] = [];
  const missing: string[] = [];
  let lastCommit: number | undefined;
  for (const name of imageNames) {
    const created = runSync('docker', ['image', 'inspect', name, '--format', '{{.Created}}']);
    if (created.status !== 0) {
      missing.push(name);
      continue;
    }
    const builtAt = Date.parse(created.out);
    lastCommit ??= Number(git(['log', '-1', '--format=%ct'])) * 1000;
    const old = builtAt < lastCommit ? ', older than the last commit: --build to rebuild it' : '';
    ready.push({ name, target: `image \`${name}\` built ${new Date(builtAt).toLocaleString('en-GB')}${old}` });
  }
  if (!ready.length)
    return {
      ok: false,
      reason:
        missing.length > 1
          ? `no local images ${missing.map((n) => `"${n}"`).join(', ')}: build them first (scanboard --build)`
          : `no local image "${missing[0]}": build it first (scanboard --build)`,
    };
  return { ok: true, ready, missing };
}

/** An image check's target: each image scanned, as its part says, then the ones that weren't there. */
const imagesTarget = (parts: string[], missing: string[]) =>
  [...parts, ...missing.map((n) => `image \`${n}\` not built (scanboard --build builds it): not scanned`)].join('; ');

type Runner = (logFile: WriteStream) => Promise<Outcome>;

/** KEV and EPSS, read once a run: the audit and the image check both ask, at the same time. */
let exploitFeeds: Promise<ExploitFeeds> | undefined;

/**
 * A check's vulnerabilities with what is known of their exploitation (exploit.mts): their CVEs, CISA's KEV listing,
 * FIRST's EPSS. Catalogues that couldn't be read, or are old, are named in the target; the findings stay as they are.
 */
async function withExploitData(outcome: Outcome): Promise<Outcome> {
  if (!outcome.findings.length) return outcome;
  const { findings, note, kevChecked } = await addExploitData(
    outcome.findings,
    (ghsas) => lookupOsv(ghsas, join(out, 'osv-cache.json')),
    () => (exploitFeeds ??= loadFeeds(out)),
  );
  return {
    ...outcome,
    findings,
    target: note ? `${outcome.target}; ${note}` : outcome.target,
    ...(kevChecked === undefined ? {} : { kevChecked }),
  };
}

/**
 * Each project's dependencies, with its own tool, and the front-end libraries no lockfile lists, merged into the one
 * audit check (mergeAudit).
 */
const runAudit: Runner = async (logFile) => {
  const many = project.projects.length > 1;
  const parts = await Promise.all([
    ...project.projects.map((p): Promise<AuditPart> => {
      if (p.type === 'node')
        return auditNode(p, logFile, many)
          .then((part) => withPosture(p, part, logFile))
          .then((part) =>
            withLicences(part, p, () => nodeProduction(join(root, projectDir(p)), () => nodeManifests(join(root, projectDir(p)))), logFile),
          );
      if (p.type === 'python') return auditPython(p, logFile);
      if (p.type === 'php')
        return auditPhp(p, logFile).then((part) => withLicences(part, p, () => phpProduction(join(root, projectDir(p))), logFile));
      if (p.type === 'wordpress') return Promise.resolve(auditWordpress(p, logFile));
      return auditDotnet(p, logFile);
    }),
    auditLibraries(logFile),
  ]);
  return mergeAudit(parts.filter((p) => p !== undefined));
};

/**
 * The project's production dependencies' licences against the policy in "licences" (licences.mts), when there is one:
 * the lockfile's, else the installed packages', else the registries' (licence-sources.mts). Attached to the part, so
 * they're there whatever its audit did; a problem (no lockfile, a registry unreachable) goes in audit's reason.
 */
async function withLicences(
  part: AuditPart,
  p: ProjectSpec,
  production: () => PackageLicence[] | { packages: PackageLicence[] } | string,
  logFile: WriteStream,
): Promise<AuditPart> {
  const policy = project.config.licences;
  if (!policy) return part;
  const dir = projectDir(p);
  const label = `${p.type} ${dir}`;
  const listed = production();
  if (typeof listed === 'string') return { ...part, licences: { findings: [], problem: `${label}: licences not checked: ${listed}` } };
  const packages = Array.isArray(listed) ? listed : listed.packages;
  const cwd = join(root, dir);
  fromInstalled(packages, cwd, root);
  const asked = await fromRegistries(packages, { cacheFile: join(out, 'licences-cache.json'), npmRegistry: npmRegistries(cwd, root) });
  const judged = packages.filter((x) => !asked.unreachable.includes(x));
  const bySource = new Map<string, number>();
  for (const x of judged) bySource.set(x.source ?? 'nowhere', (bySource.get(x.source ?? 'nowhere') ?? 0) + 1);
  logFile.write(
    `licences of ${label}: ${packages.length} production package(s), the licence read from ${[...bySource].map(([s, n]) => `${s} ${n}`).join(', ') || 'none'}${asked.problem ? `; ${asked.problem}` : ''}\n`,
  );
  const findings = fromLicences(judged, policy, label);
  for (const f of findings) logFile.write(`  ${f.title}\n`);
  return { ...part, licences: { findings, ...(asked.problem ? { problem: `${label}: ${asked.problem}` } : {}) } };
}

/** The lockfiles of a node project, in the order auditNode picks one, with their package manager. */
const NODE_LOCKS: [string, Pm][] = [
  ['pnpm-lock.yaml', 'pnpm'],
  ['package-lock.json', 'npm'],
  ['npm-shrinkwrap.json', 'npm'],
  ['yarn.lock', 'yarn'],
  ['bun.lock', 'bun'],
  ['bun.lockb', 'bun'],
];

/**
 * A node project's install posture (posture.mts) added to its audit part: from its files, so there even when the
 * audit failed. The package manager's version: the one the project declares, else the one that ran the audit.
 */
function withPosture(p: ProjectSpec, part: AuditPart, logFile: WriteStream): AuditPart {
  const dir = projectDir(p);
  const cwd = join(root, dir);
  const lock = NODE_LOCKS.find(([file]) => existsSync(join(cwd, file)));
  if (!lock) return part;
  const [lockFile, pm] = lock;
  const ran = /^(npm|pnpm|yarn|bun) (\d+\.\d+\.\d+)/.exec(part.tool ?? '');
  const read = (file: string) => {
    try {
      return readFileSync(join(cwd, file), 'utf8');
    } catch {
      return undefined;
    }
  };
  const posture = nodePosture({
    pm,
    lockFile,
    read,
    ranVersion: ran?.[1] === pm ? ran[2] : undefined,
    manifests: pm === 'yarn' ? nodeManifests(cwd) : undefined,
  });
  logFile.write(
    `posture of node ${dir}: ${posture.version ? `${pm} ${posture.version} (${posture.versionFrom === 'declared' ? 'declared by the project' : 'the one that ran'})` : `${pm}, its version unknown: the settings not judged`}, ${posture.problems.length} problem(s)\n`,
  );
  return { ...part, posture: fromPosture(posture.problems, dir) };
}

/**
 * A dotnet solution or project: `dotnet restore`, then `dotnet list package --vulnerable --include-transitive`, which
 * gives each vulnerable package (direct or transitive) with NuGet's severity and the advisory; OSV adds the fixed
 * version NuGet's report leaves out. Restore evaluates the repository's MSBuild files and may need private feeds'
 * credentials: a failure is this project's problem, with the tail of its output.
 */
async function auditDotnet(p: ProjectSpec, logFile: WriteStream): Promise<AuditPart> {
  const label = `dotnet ${p.path}`;
  const target = `NuGet packages of ${p.path}`;
  const failed = (problem: string): AuditPart => ({ project: label, target, findings: [], problem: `${label}: ${problem}` });
  const path = join(root, p.path);
  if (!existsSync(path)) return failed('not found');
  // no telemetry, no first-run banner, unless the user chose otherwise
  process.env.DOTNET_CLI_TELEMETRY_OPTOUT ??= '1';
  process.env.DOTNET_NOLOGO ??= '1';
  const restore = await run('dotnet', ['restore', path], { logFile });
  if (restore.status === null) return failed('the .NET SDK (dotnet) not found: https://dotnet.microsoft.com/download');
  if (restore.status !== 0) return failed(`dotnet restore failed (exit ${restore.status}): ${tail(restore.out || restore.err)}`);
  const list = await run('dotnet', ['list', path, 'package', '--vulnerable', '--include-transitive', '--format', 'json'], { logFile });
  let report: DotnetListReport;
  try {
    report = JSON.parse(list.out) as DotnetListReport;
  } catch {
    return failed(`dotnet list package gave no report (exit ${list.status}): ${tail(list.err || list.out)}`);
  }
  const reportFile = join(out, `dotnet-${slugOf(p.path)}.json`);
  writeFileSync(reportFile, JSON.stringify(report, null, 2));
  const vulns = dotnetVulnerabilities(report);
  const tests = new Map<string, boolean>();
  const isTest = (file: string) => {
    if (!tests.has(file)) {
      let text = '';
      try {
        text = readFileSync(file, 'utf8');
      } catch {
        // unreadable: counted as an app project, the safer side
      }
      tests.set(file, isTestProject(text));
    }
    return tests.get(file)!;
  };
  const osv = await lookupOsv(
    vulns.map((v) => v.advisory),
    join(out, 'osv-cache.json'),
  );
  const findings = fromDotnetAudit(vulns, isTest, rel, osv, label);
  const sdk = await run('dotnet', ['--version']);
  const part: AuditPart = {
    project: label,
    target,
    tool: sdk.status === 0 ? `.NET SDK ${sdk.out}` : undefined,
    report: rel(reportFile),
    findings,
  };
  if (!project.config.licences) return part;
  const every = await run('dotnet', ['list', path, 'package', '--include-transitive', '--format', 'json'], { logFile });
  return withLicences(
    part,
    p,
    () => {
      try {
        return dotnetProduction(JSON.parse(every.out) as DotnetListReport, isTest);
      } catch {
        return `dotnet list package gave no report (exit ${every.status})`;
      }
    },
    logFile,
  );
}

/**
 * A WordPress site (wordpress.mts): its core, plugins and themes listed in the log, none checked for vulnerabilities:
 * scanboard has no WordPress vulnerability feed yet, so the part says so (unchecked), never clean. Core's release is
 * eol's (wp-includes/version.php against endoflife.date).
 */
function auditWordpress(p: ProjectSpec, logFile: WriteStream): AuditPart {
  const dir = projectDir(p);
  const label = `wordpress ${dir}`;
  const read = (f: string) => {
    try {
      return readFileSync(join(root, f), 'utf8');
    } catch {
      return undefined;
    }
  };
  const site = wordpressSite(
    dir,
    repositoryFiles(root).map((f) => f.replace(/\\/g, '/')),
    read,
  );
  const summary = siteSummary(site);
  logFile.write(`${label}: ${summary}\n`);
  for (const e of site.extensions) logFile.write(`  ${e.kind} ${e.slug} ${e.version ?? '(no version)'} (${e.file})\n`);
  return {
    project: label,
    target: `WordPress at ${dir}: ${summary}`,
    findings: [],
    unchecked: `${label}: core, plugins and themes not checked for vulnerabilities (no WordPress vulnerability feed yet; eol checks core's release)`,
  };
}

/**
 * A php project: `composer audit --locked`, from composer.lock alone (no vendor/, no PHP extensions needed), with
 * Composer's plugins off: scanboard runs no code of the repository's. composer.lock tells dev packages from the others
 * (one run, no --no-dev pass) and gives the locked versions the report leaves out; OSV the severities it lacks.
 */
async function auditPhp(p: ProjectSpec, logFile: WriteStream): Promise<AuditPart> {
  const dir = projectDir(p);
  const cwd = join(root, dir);
  const label = `php ${dir}`;
  const target = `dependencies in ${dir === '.' ? '' : `${dir}/`}composer.lock`;
  const failed = (problem: string): AuditPart => ({ project: label, target, findings: [], problem: `${label}: ${problem}` });
  if (!existsSync(join(cwd, 'composer.lock')))
    return failed('no composer.lock, so its dependencies are not audited (composer update writes one)');
  const notFound = 'Composer not found: https://getcomposer.org/download/';
  const r = await composer(['audit', '--format=json', '--locked', '--no-interaction', '--no-plugins'], logFile, cwd);
  if (r.status === null) return failed(notFound);
  let parsed: unknown;
  try {
    parsed = JSON.parse(r.out); // exits 1 for vulnerabilities, 2 for abandoned packages: the JSON tells
  } catch {
    // cmd.exe's own answer when there's no composer.bat
    if (process.platform === 'win32' && /not recognized as an internal or external command/i.test(r.err)) return failed(notFound);
    return failed(`composer audit gave no report (exit ${r.status}): ${tail(r.err || r.out)}`);
  }
  const report = checkComposerReport(parsed);
  if (typeof report === 'string') return failed(`composer audit: ${report}`);
  const lock = readJson<ComposerLock>(join(cwd, 'composer.lock'));
  if (!lock) return failed('composer.lock is not valid JSON');
  const locked = lockedPackages(lock, readJson<ComposerJson>(join(cwd, 'composer.json')));
  const reportFile = join(out, `php-${slugOf(dir)}.composer-audit.json`);
  writeFileSync(reportFile, JSON.stringify(report, null, 2));
  // the GHSA when there is one; the CVE for those only FriendsOfPHP lists (Composer gives them no severity)
  const ids = composerAdvisories(report).flatMap((a) => {
    const ghsa = ghsaOf(a);
    return ghsa ? [ghsa] : a.cve ? [a.cve] : [];
  });
  const osv = await lookupOsv(ids, join(out, 'osv-cache.json'));
  const findings = fromComposerAudit(report, locked, osv, label);
  const version = /Composer (?:version )?(\d+\.\d+\.\d+)/.exec((await composer(['--version', '--no-ansi'], undefined, cwd)).out)?.[1];
  return { project: label, target, tool: version ? `Composer ${version}` : undefined, report: rel(reportFile), findings };
}

/** A name for a project's files in the data folder: "root" for the root, else its path with dashes. */
const slugOf = (dir: string) => (dir === '.' ? 'root' : dir.replace(/[^\w.-]+/g, '-'));

/** The requirements files of a python project: requirements*.txt in its folder, and *.txt in a requirements/ folder. */
function requirementsFiles(cwd: string): string[] {
  const list = (d: string) => {
    try {
      return readdirSync(join(cwd, d));
    } catch {
      return [];
    }
  };
  return [
    ...list('.').filter((f) => /^requirements[\w.-]*\.txt$/i.test(f)),
    ...list('requirements')
      .filter((f) => /\.txt$/i.test(f))
      .map((f) => `requirements/${f}`),
  ].sort(byCodeUnit);
}

/**
 * A python project: uv makes a fully pinned list (from uv.lock, requirements files or pyproject.toml; Pipfile.lock is
 * read directly), pip-audit audits it without resolving anything (--no-deps --disable-pip), OSV rates what it finds.
 * The production subset (uv's --no-default-groups, Pipfile's default, requirements files not named like dev/test, a
 * pyproject's own dependencies) tells production from dev dependencies.
 */
async function auditPython(p: ProjectSpec, logFile: WriteStream): Promise<AuditPart> {
  const dir = projectDir(p);
  const cwd = join(root, dir);
  const label = `python ${dir}`;
  const where = dir === '.' ? '' : `${dir}/`;
  const has = (f: string) => existsSync(join(cwd, f));
  const failed = (target: string, problem: string): AuditPart => ({
    project: label,
    target,
    findings: [],
    problem: `${label}: ${problem}`,
  });
  const uv = (args: string[]) => run('uv', args, { logFile, cwd });
  const uvProblem = (r: Ran, what: string) =>
    r.status === null ? 'uv not found (https://docs.astral.sh/uv/, e.g. pipx install uv)' : `${what} failed: ${tail(r.err || r.out)}`;
  const compile = async (args: string[]): Promise<Pinned[] | string> => {
    const r = await uv(['pip', 'compile', ...args, '--no-header', '--no-annotate', '--quiet']);
    return r.status === 0 ? parsePinned(r.out) : uvProblem(r, `uv pip compile ${args[0]}`);
  };

  let source: PythonSource;
  let target: string;
  let all: Pinned[];
  let prod: Pinned[];
  if (has('uv.lock')) {
    source = 'uv.lock';
    target = `dependencies in ${where}uv.lock`;
    const base = ['export', '--frozen', '--no-hashes', '--no-emit-project', '--no-header', '--no-annotate', '--format', 'requirements-txt'];
    const [a, b] = await Promise.all([uv([...base, '--all-groups']), uv([...base, '--no-default-groups'])]);
    if (a.status !== 0) return failed(target, uvProblem(a, 'uv export'));
    if (b.status !== 0) return failed(target, uvProblem(b, 'uv export'));
    [all, prod] = [parsePinned(a.out), parsePinned(b.out)];
  } else if (has('Pipfile.lock')) {
    source = 'Pipfile.lock';
    target = `dependencies in ${where}Pipfile.lock`;
    try {
      const lock = parsePipfileLock(readFileSync(join(cwd, 'Pipfile.lock'), 'utf8'));
      [all, prod] = [[...lock.prod, ...lock.dev], lock.prod];
    } catch (e) {
      return failed(target, `Pipfile.lock unreadable: ${(e as Error).message}`);
    }
  } else if (requirementsFiles(cwd).length) {
    source = 'requirements';
    const files = requirementsFiles(cwd);
    target = `dependencies in ${files.map((f) => where + f).join(', ')}`;
    const compiled = await Promise.all(files.map((f) => compile([f])));
    const problem = compiled.find((c): c is string => typeof c === 'string');
    if (problem) return failed(target, problem);
    const lists = compiled as Pinned[][];
    all = lists.flat();
    prod = lists.filter((_, i) => !isDevRequirements(files[i])).flat();
  } else if (has('pyproject.toml') || has('setup.py')) {
    source = 'pyproject';
    const file = has('pyproject.toml') ? 'pyproject.toml' : 'setup.py';
    target = `dependencies in ${where}${file}, resolved now (no lockfile)`;
    const info =
      file === 'pyproject.toml' ? pyprojectInfo(readFileSync(join(cwd, file), 'utf8')) : { pep621: true, poetryOnly: false, groups: [] };
    if (info.poetryOnly)
      return failed(
        target,
        'Poetry < 2 project (dependencies only in [tool.poetry]): not supported; a uv.lock or requirements file would be',
      );
    const own = await compile([file]);
    if (typeof own === 'string') return failed(target, own);
    const withGroups = info.groups.length ? await compile([file, ...info.groups.flatMap((g) => ['--group', g])]) : own;
    if (typeof withGroups === 'string') return failed(target, withGroups);
    [all, prod] = [withGroups, own];
  } else return failed(dir, 'nothing to audit: no uv.lock, Pipfile.lock, requirements file or pyproject.toml');

  const pins = prod;
  const done = (part: AuditPart) => withLicences(part, p, () => pythonProduction(pins), logFile);
  const slug = slugOf(dir);
  const listFile = join(out, `python-${slug}.requirements.txt`);
  const reportFile = join(out, `python-${slug}.pip-audit.json`);
  writeFileSync(listFile, toRequirements(all));
  if (!all.length) return done({ project: label, target, findings: [] });
  const r = await run(
    'pip-audit',
    ['-r', listFile, '--no-deps', '--disable-pip', '--format', 'json', '--output', reportFile, '--progress-spinner', 'off'],
    { logFile, cwd },
  );
  // exits 1 when it finds something: the JSON tells
  if (r.status === null) return done(failed(target, 'pip-audit not found (e.g. pipx install pip-audit, or uv tool install pip-audit)'));
  let report: PipAuditReport;
  try {
    report = JSON.parse(readFileSync(reportFile, 'utf8')) as PipAuditReport;
  } catch {
    return done(failed(target, `pip-audit gave no report (exit ${r.status}): ${tail(r.err || r.out)}`));
  }
  const ids = report.dependencies.flatMap((d) =>
    (d.vulns ?? []).flatMap((v) => [v.id, ...(v.aliases ?? []).filter((a) => a.startsWith('GHSA-'))]),
  );
  const osv = await lookupOsv(ids, join(out, 'osv-cache.json'));
  const findings = fromPipAudit(report, new Set(prod.map((x) => normalizeName(x.name))), osv, source, label);
  const tools = await Promise.all([run('pip-audit', ['--version'], { cwd }), source === 'Pipfile.lock' ? undefined : uv(['--version'])]);
  return done({
    project: label,
    target,
    tool: tools
      .filter((t) => t?.status === 0)
      .map((t) => t!.out.split(/\s+/).slice(0, 2).join(' ')) // "uv 0.13.10", without its build details
      .join(' + '),
    report: rel(reportFile),
    findings,
  });
}

/**
 * A node project, with the package manager its lockfile belongs to: pnpm-lock.yaml → pnpm audit, package-lock.json
 * (or npm-shrinkwrap.json) → npm audit. Each runs twice in the project's folder: all dependencies, then production
 * ones only, to tell them apart.
 */
async function auditNode(p: ProjectSpec, logFile: WriteStream, many: boolean): Promise<AuditPart> {
  const dir = projectDir(p);
  const cwd = join(root, dir);
  const label = `node ${dir}`;
  const where = dir === '.' ? '' : `${dir}/`;
  if (!existsSync(join(cwd, 'pnpm-lock.yaml'))) {
    const npmLock = ['package-lock.json', 'npm-shrinkwrap.json'].find((f) => existsSync(join(cwd, f)));
    if (npmLock) return auditNpm(p, npmLock, logFile, many);
    if (existsSync(join(cwd, 'yarn.lock'))) return auditYarn(p, logFile, many);
    const bunLock = ['bun.lock', 'bun.lockb'].find((f) => existsSync(join(cwd, f)));
    if (bunLock) return auditBun(p, bunLock, logFile, many);
    return {
      project: label,
      target: `dependencies in ${where}package.json`,
      findings: [],
      problem: `${label}: no lockfile (pnpm, npm, yarn or bun install writes one)`,
    };
  }
  const target = `dependencies in ${where}pnpm-lock.yaml`;
  const parse = async (args: string[]): Promise<AuditReport | string> => {
    const r = await pnpm(['audit', '--json', ...args], logFile, cwd);
    let report: unknown;
    try {
      report = JSON.parse(r.out); // exits 1 when it finds something: the JSON tells
    } catch {
      return `${['pnpm audit', ...args].join(' ')} gave no report (exit ${r.status}): ${tail(r.err || r.out)}`;
    }
    // pnpm's report has advisories and metadata; anything else (npm's, an error) must never read as "clean"
    if (typeof report !== 'object' || report === null || !('metadata' in report || 'advisories' in report))
      return `${['pnpm audit', ...args].join(' ')} gave an unexpected report (exit ${r.status}): ${tail(r.out.slice(0, 300))}`;
    return report as AuditReport;
  };
  const [all, prod] = await Promise.all([parse([]), parse(['--prod'])]);
  for (const r of [all, prod])
    if (typeof r === 'string') return { project: label, target, findings: [], problem: many ? `${label}: ${r}` : r };
  const report = nodeReportFile(dir, many);
  writeFileSync(report, JSON.stringify(all, null, 2));
  const findings = fromAudit(all as AuditReport, new Set(Object.keys((prod as AuditReport).advisories ?? {})));
  const version = (await pnpm(['--version'], undefined, cwd)).out;
  return { project: label, target, tool: `pnpm ${version}`, report: rel(report), findings };
}

/**
 * yarn (src/yarn.mts): the one the project uses (corepack and its packageManager field, or a yarnPath), from
 * yarn.lock alone. Yarn 1: `yarn audit`, then its production groups; yarn 2+: `yarn npm audit --all --recursive`,
 * then `--environment production`. One after the other: yarn 2+ writes its install state.
 */
async function auditYarn(p: ProjectSpec, logFile: WriteStream, many: boolean): Promise<AuditPart> {
  const dir = projectDir(p);
  const cwd = join(root, dir);
  const label = `node ${dir}`;
  const target = `dependencies in ${dir === '.' ? '' : `${dir}/`}yarn.lock`;
  const failed = (problem: string): AuditPart => ({
    project: label,
    target,
    findings: [],
    problem: many ? `${label}: ${problem}` : problem,
  });
  const v = await yarn(['--version'], undefined, cwd);
  const major = Number(/^(\d+)\./.exec(v.out)?.[1]);
  if (v.status !== 0 || !major) return failed(`yarn not found (corepack enable, or npm install -g yarn): ${tail(v.err || v.out)}`);
  let lockText = '';
  try {
    lockText = readFileSync(join(cwd, 'yarn.lock'), 'utf8');
  } catch {
    // unreadable: yarn says so below
  }
  if (major === 1 && /^__metadata:/m.test(lockText))
    return failed(
      `yarn.lock is for yarn 2 or later, but yarn ${v.out} runs here: corepack enable (the project's packageManager picks the version)`,
    );
  const report = nodeReportFile(dir, many);
  if (major === 1) {
    const parse = async (args: string[]) => {
      const r = await yarn(['audit', '--json', ...args], logFile, cwd);
      const checked = yarnClassicReport(r.out);
      return typeof checked === 'string' ? `${['yarn audit', ...args].join(' ')}: ${checked} (exit ${r.status}): ${tail(r.err)}` : checked;
    };
    const all = await parse([]);
    if (typeof all === 'string') return failed(all);
    const prod = await parse(['--groups', 'dependencies', 'optionalDependencies']);
    if (typeof prod === 'string') return failed(prod);
    writeFileSync(report, JSON.stringify(all, null, 2));
    const findings = fromAudit(all, new Set(Object.keys(prod.advisories ?? {})), 'yarn');
    return { project: label, target, tool: `yarn ${v.out}`, report: rel(report), findings };
  }
  // yarn 2+ writes its install state (.yarn/install-state.gz): removed again unless the project had it
  const yarnDir = join(cwd, '.yarn');
  const state = join(yarnDir, 'install-state.gz');
  const had = { dir: existsSync(yarnDir), state: existsSync(state) };
  const berry = async (): Promise<AuditPart> => {
    const audit = (args: string[]) => yarn(['npm', 'audit', '--json', '--all', '--recursive', ...args], logFile, cwd);
    if (major < 4) {
      const parse = async (args: string[]) => {
        const r = await audit(args);
        let parsed: unknown;
        try {
          parsed = JSON.parse(r.out);
        } catch {
          return `${['yarn npm audit', ...args].join(' ')} gave no report (exit ${r.status}): ${tail(r.err || r.out)}`;
        }
        const checked = yarnNpm6Report(parsed);
        return typeof checked === 'string' ? `${['yarn npm audit', ...args].join(' ')}: ${checked}` : checked;
      };
      const all = await parse([]);
      if (typeof all === 'string') return failed(all);
      const prod = await parse(['--environment', 'production']);
      if (typeof prod === 'string') return failed(prod);
      writeFileSync(report, JSON.stringify(all, null, 2));
      const findings = fromAudit(all, new Set(Object.keys(prod.advisories ?? {})), 'yarn');
      return { project: label, target, tool: `yarn ${v.out}`, report: rel(report), findings };
    }
    const parse = async (args: string[]) => {
      const r = await audit(args);
      const checked = yarnBerryAdvisories(r.out, r.status);
      return typeof checked === 'string' ? `${['yarn npm audit', ...args].join(' ')}: ${checked}: ${tail(r.err || r.out)}` : checked;
    };
    const all = await parse([]);
    if (typeof all === 'string') return failed(all);
    const prod = await parse(['--environment', 'production']);
    if (typeof prod === 'string') return failed(prod);
    writeFileSync(report, JSON.stringify(all, null, 2));
    const findings = fromBulkAudit(all, new Set(prod.map(bulkKey)), yarnBerryGraph(lockText), 'yarn');
    return { project: label, target, tool: `yarn ${v.out}`, report: rel(report), findings };
  };
  try {
    return await berry();
  } finally {
    if (!had.state) rmSync(state, { force: true });
    if (!had.dir && existsSync(yarnDir) && !readdirSync(yarnDir).length) rmSync(yarnDir, { recursive: true, force: true });
  }
}

/**
 * bun (src/bun.mts): `bun audit --json`, then `--prod`; the installed versions and who pulls each package in from
 * bun.lock (not from the binary bun.lockb: the findings then go without versions).
 */
async function auditBun(p: ProjectSpec, lockFile: string, logFile: WriteStream, many: boolean): Promise<AuditPart> {
  const dir = projectDir(p);
  const cwd = join(root, dir);
  const label = `node ${dir}`;
  const target = `dependencies in ${dir === '.' ? '' : `${dir}/`}${lockFile}`;
  const failed = (problem: string): AuditPart => ({
    project: label,
    target,
    findings: [],
    problem: many ? `${label}: ${problem}` : problem,
  });
  const v = await bun(['--version'], undefined, cwd);
  if (v.status !== 0) return failed(`bun not found (https://bun.sh): ${tail(v.err || v.out)}`);
  let lock: BunLock | undefined;
  try {
    if (lockFile === 'bun.lock') lock = parseBunLock(readFileSync(join(cwd, lockFile), 'utf8'));
  } catch {
    // unreadable: the findings go without versions
  }
  const graph = bunLockGraph(lock);
  const parse = async (args: string[]) => {
    const r = await bun(['audit', '--json', ...args], logFile, cwd);
    let parsed: unknown;
    try {
      parsed = JSON.parse(r.out); // exits 1 when it finds something: the JSON tells
    } catch {
      return `${['bun audit', ...args].join(' ')} gave no report (exit ${r.status}): ${tail(r.err || r.out)}`;
    }
    const checked = checkBunReport(parsed);
    return typeof checked === 'string' ? `${['bun audit', ...args].join(' ')}: ${checked}` : bunAdvisories(checked, graph);
  };
  const [all, prod] = await Promise.all([parse([]), parse(['--prod'])]);
  if (typeof all === 'string') return failed(all);
  if (typeof prod === 'string') return failed(prod);
  const report = nodeReportFile(dir, many);
  writeFileSync(report, JSON.stringify(all, null, 2));
  const findings = fromBulkAudit(all, new Set(prod.map(bulkKey)), graph, 'bun');
  return { project: label, target, tool: `bun ${v.out}`, report: rel(report), findings };
}

/** A node project's raw audit report: audit.json for one project (as in 0.2.0); several: one file each. */
const nodeReportFile = (dir: string, many: boolean) => join(out, many ? `audit-node-${slugOf(dir)}.json` : 'audit.json');

/**
 * npm audit (npm 7+), all dependencies and then --omit=dev, from the lockfile alone (no node_modules needed);
 * package-lock.json gives the installed versions npm's report leaves out.
 */
async function auditNpm(p: ProjectSpec, lockFile: string, logFile: WriteStream, many: boolean): Promise<AuditPart> {
  const dir = projectDir(p);
  const cwd = join(root, dir);
  const label = `node ${dir}`;
  const target = `dependencies in ${dir === '.' ? '' : `${dir}/`}${lockFile}`;
  const failed = (problem: string): AuditPart => ({
    project: label,
    target,
    findings: [],
    problem: many ? `${label}: ${problem}` : problem,
  });
  const parse = async (args: string[]): Promise<NpmAuditReport | string> => {
    const what = ['npm audit', ...args].join(' ');
    const r = await npm(['audit', '--json', ...args], logFile, cwd);
    if (r.status === null) return `npm not found: ${r.err}`;
    let report: unknown;
    try {
      report = JSON.parse(r.out); // exits 1 when it finds something: the JSON tells
    } catch {
      return `${what} gave no report (exit ${r.status}): ${tail(r.err || r.out)}`;
    }
    const checked = checkNpmReport(report);
    return typeof checked === 'string' ? `${what}: ${checked}` : checked;
  };
  // --include=dev: an .npmrc with omit=dev would otherwise leave the dev dependencies out of "all"
  const [all, prod] = await Promise.all([parse(['--include=dev']), parse(['--omit=dev'])]);
  if (typeof all === 'string') return failed(all);
  if (typeof prod === 'string') return failed(prod);
  let lock: PackageLock | undefined;
  try {
    lock = JSON.parse(readFileSync(join(cwd, lockFile), 'utf8')) as PackageLock;
  } catch {
    // unreadable: the findings go without installed versions
  }
  const report = nodeReportFile(dir, many);
  writeFileSync(report, JSON.stringify(all, null, 2));
  const findings = fromNpmAudit(all, new Set(npmAdvisories(prod).map((a) => a.source)), lock);
  const version = (await npm(['--version'], undefined, cwd)).out;
  return { project: label, target, tool: `npm ${version}`, report: rel(report), findings };
}

/** One scanner's findings on the images (merged across them), its report, its version; a string: why it failed. */
type ImageScan = {
  scanner: ImageScanner;
  findings: SecurityFinding[];
  report: string;
  tool: string;
  parts?: string[];
  /** Trivy's: each image's OS, in words (trivyOs) */
  osOf?: Map<string, string | undefined>;
};
type ReadyImage = { name: string; target: string };

/** Docker Scout on each image, one after the other, into scout.sarif (with several images, a run per image). */
async function scoutScan(ready: ReadyImage[], logFile: WriteStream): Promise<ImageScan | string> {
  const many = ready.length > 1;
  const sarifPath = join(out, 'scout.sarif');
  clearResults(sarifPath);
  const sarifs: ScoutSarif[] = [];
  const perImage: { image: string; findings: SecurityFinding[] }[] = [];
  for (const { name } of ready) {
    const r = await run('docker', ['scout', 'cves', name, '--format', 'sarif', '--output', sarifPath], { logFile });
    if (r.status !== 0) return `docker scout failed${many ? ` on ${name}` : ''}: ${tail(r.err)}`;
    let sarif: ScoutSarif;
    try {
      sarif = JSON.parse(readFileSync(sarifPath, 'utf8')) as ScoutSarif;
    } catch (e) {
      return `docker scout wrote no report${many ? ` on ${name}` : ''}: ${(e as Error).message}`;
    }
    if (!Array.isArray(sarif?.runs)) return `docker scout${many ? ` on ${name}` : ''}: its report has no "runs"`;
    sarifs.push({ ...sarif, runs: sarif.runs.map((x) => ({ ...x, properties: { ...x.properties, image: name } })) });
    perImage.push({ image: name, findings: fromScout(sarif, name) });
  }
  if (many) writeFileSync(sarifPath, JSON.stringify({ ...sarifs[0], runs: sarifs.flatMap((x) => x.runs) }, null, 2));
  const driver = sarifs[0].runs[0]?.tool.driver;
  return {
    scanner: 'scout',
    findings: mergeImageFindings(perImage),
    report: rel(sarifPath),
    tool: `Docker Scout${driver?.version ? ` ${driver.version}` : ''}`,
  };
}

/**
 * Trivy (trivy.mts) from its image pinned by digest, into trivy.json (with several images, the list of its reports).
 * Each image goes in as a `docker save` archive, so the Docker socket is never handed to a container; the
 * vulnerability database stays in a shared volume between runs.
 */
async function trivyScan(ready: ReadyImage[], logFile: WriteStream): Promise<ImageScan | string> {
  const many = ready.length > 1;
  const failed = (reason: string, name: string) => (many ? reason.replace(/^(.+?): /, `$1 on ${name}: `) : reason);
  // one image after the other: each saved, scanned and removed (about 1 GB each)
  const reports: TrivyReport[] = [];
  const parts: string[] = [];
  const perImage: { image: string; findings: SecurityFinding[] }[] = [];
  const osOf = new Map<string, string | undefined>();
  for (const { name, target: built } of ready) {
    const report = await trivyImageReport(name, logFile);
    if (typeof report === 'string') return failed(report, name);
    reports.push(report);
    const os = trivyOs(report);
    osOf.set(name, os);
    parts.push(os ? `${built} (${os})` : built);
    perImage.push({ image: name, findings: fromTrivy(report, name) });
  }
  const reportPath = join(out, 'trivy.json');
  writeFileSync(reportPath, JSON.stringify(many ? reports : reports[0], null, 2));
  return {
    scanner: 'trivy',
    findings: mergeImageFindings(perImage),
    report: rel(reportPath),
    tool: `Trivy ${reports[0].Trivy?.Version ?? TRIVY_VERSION}`,
    parts,
    osOf,
  };
}

/**
 * Trivy's report on one local image, saved with `docker save` and read from the archive (the Docker socket is never
 * handed to a container); a string: why there's none. `extra`: more of Trivy's flags.
 */
async function trivyImageReport(name: string, logFile: WriteStream, extra: string[] = []): Promise<TrivyReport | string> {
  const work = join(project.dirs.data, 'trivy');
  mkdirSync(work, { recursive: true });
  const archive = join(work, 'image.tar');
  const resultsPath = join(work, 'results.json');
  rmSync(resultsPath, { force: true });
  try {
    const saved = await run('docker', ['save', '-o', archive, name], { logFile, keepOut: false });
    if (saved.status !== 0) return `docker save failed: ${tail(saved.err)}`;
    // trivy exits 0 with findings too (no --exit-code): a failure is a failure
    const r = await run(
      'docker',
      [
        'run',
        '--rm',
        '--mount',
        `type=bind,source=${work},target=/work`,
        '--mount',
        `type=volume,source=${TRIVY_CACHE_VOLUME},target=/root/.cache/trivy`,
        TRIVY_IMAGE,
        'image',
        '--input',
        '/work/image.tar',
        '--scanners',
        'vuln',
        // nothing but the database download: no telemetry, no version check
        '--disable-telemetry',
        '--skip-version-check',
        '--offline-scan',
        ...extra,
        '--format',
        'json',
        '--output',
        '/work/results.json',
      ],
      { logFile, keepOut: false },
    );
    if (r.status !== 0) return `trivy failed: ${tail(r.err)}`;
  } finally {
    rmSync(archive, { force: true });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(resultsPath, 'utf8'));
  } catch (e) {
    return `trivy wrote no report: ${(e as Error).message}`;
  } finally {
    rmSync(resultsPath, { force: true }); // kept in trivy.json, next to the other reports
  }
  const report = checkTrivyReport(parsed);
  if (typeof report === 'string') return `trivy: ${report}`;
  // Trivy names the archive it read (/work/image.tar): the image's name says which report this is
  return { ...report, ArtifactName: name };
}

/**
 * Each image against today's release of its base (base-image.mts): the final stage's FROM read from the image's
 * Dockerfile, that reference pulled for the image's platform (`docker pull`, with the user's own registry logins: what
 * `scanboard --build` pulls anyway) and listed by Trivy, after the image scan, so its database is there. What couldn't
 * be compared, image by image, in words: the target says it, the findings stay as they are.
 */
async function baseComparisons(
  ready: ReadyImage[],
  osOf: Map<string, string | undefined>,
  logFile: WriteStream,
): Promise<{ comparisons: BaseComparison[]; notes: string[] }> {
  const comparisons: BaseComparison[] = [];
  const notes: string[] = [];
  const listed = new Map<string, Pick<BaseComparison, 'packages' | 'files' | 'vulnerable' | 'os'> | string>();
  for (const { name } of ready) {
    const spec = project.images.find((i) => i.name === name);
    if (!spec) continue; // an image named with --image only: no Dockerfile known
    const dockerfile = relative(root, resolve(root, spec.dockerfile ?? join(spec.context, 'Dockerfile'))).replace(/\\/g, '/');
    const text = readIfThere(join(root, dockerfile));
    if (text === undefined) continue; // built elsewhere
    const base = finalBase(text);
    if (typeof base === 'string') {
      notes.push(`${name}'s base not compared: ${base}`);
      continue;
    }
    const platform = runSync('docker', [
      'image',
      'inspect',
      name,
      '--format',
      '{{.Os}}/{{.Architecture}}{{if .Variant}}/{{.Variant}}{{end}}',
    ]).out;
    const key = `${base.pull}\0${platform}`;
    if (!listed.has(key)) {
      const pulled = await run('docker', ['pull', ...(platform ? ['--platform', platform] : []), base.pull], { logFile, keepOut: false });
      const report =
        pulled.status !== 0 ? `docker pull failed: ${tail(pulled.err)}` : await trivyImageReport(base.pull, logFile, ['--skip-db-update']);
      listed.set(
        key,
        typeof report === 'string'
          ? report
          : { packages: basePackages(report), files: baseFiles(report), vulnerable: baseVulnerabilities(report), os: trivyOs(report) },
      );
    }
    const today = listed.get(key)!;
    if (typeof today === 'string') notes.push(`${name}'s base ${base.pull} not compared: ${today}`);
    else {
      const release = releaseOf(today.os);
      comparisons.push({ image: name, dockerfile, base, ...today, sameRelease: !!release && release === releaseOf(osOf.get(name)) });
      notes.push(`base ${base.pull} today${today.os ? `: ${today.os}` : ''}`);
    }
  }
  return { comparisons, notes };
}

const SCANNER_NAME: Record<ImageScanner, string> = { scout: 'Docker Scout', trivy: 'Trivy' };

/**
 * The image check: Docker Scout and Trivy on each image, at the same time, their findings as one list
 * (mergeImageScans). Scout runs when its plugin is installed, Trivy always ("imageScanners" can leave either out).
 * One that couldn't run (Scout's plugin missing) or failed leaves a partial result: the other's findings, and why, so
 * the ones only it finds don't read as fixed. Both failing is the check's failure.
 */
const runImage: Runner = async (logFile) => {
  const state = imagesState();
  if (!state.ok) return unavailable(state.reason, imagesNamed());
  const wanted = project.config.imageScanners;
  const noScout = wanted.includes('scout') && runSync('docker', ['scout', 'version']).status !== 0;
  const scanners = wanted.filter((s) => s !== 'scout' || !noScout);
  if (!scanners.length) return unavailable('the docker scout plugin is not installed, and "imageScanners" leaves Trivy out', imagesNamed());
  const scans = await Promise.all(scanners.map((s) => (s === 'scout' ? scoutScan(state.ready, logFile) : trivyScan(state.ready, logFile))));
  const ok = scans.filter((x): x is ImageScan => typeof x !== 'string');
  const problems = scans.filter((x): x is string => typeof x === 'string');
  const trivy = ok.find((x) => x.scanner === 'trivy');
  const target = imagesTarget(trivy?.parts ?? state.ready.map((x) => x.target), state.missing);
  if (!ok.length) return { status: 'error', reason: problems.join('; '), target, findings: [] };
  const missing = [
    ...(noScout ? ['Docker Scout not run: its plugin is not installed ("imageScanners": ["trivy"] leaves it out on purpose)'] : []),
    ...problems,
  ];
  // today's base, by the same Trivy: what a rebuild would clear
  const based = trivy ? await baseComparisons(state.ready, trivy.osOf ?? new Map(), logFile) : { comparisons: [], notes: [] };
  return withFindings({
    ...(missing.length ? { reason: `${missing.join('; ')}: ${ok.map((x) => SCANNER_NAME[x.scanner]).join(' and ')}'s findings only` } : {}),
    target: [target, ...based.notes].join('; '),
    tool: ok.map((x) => x.tool).join(', '),
    // Trivy's report when it ran (no login to read its links), else Scout's; the other is next to it
    report: (trivy ?? ok[0]).report,
    // what Trivy found in the image: its report on today's base says whether a rebuild clears it
    findings: compareWithBase(mergeImageScans(ok), based.comparisons, new Set(trivy?.findings.map((f) => f.id))),
  });
};

/**
 * What git ignores, as `git ls-files --ignored` names it: a folder once (its path ends in /) when all of it is
 * ignored, else each file. Nothing when git can't tell (not a repository).
 */
function gitIgnored(): { dirs: string[]; files: string[] } {
  const r = spawnSync('git', ['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--directory'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const paths = r.status === 0 ? r.stdout.split('\0').filter(Boolean) : [];
  return {
    dirs: paths.filter((p) => p.endsWith('/')).map((p) => p.slice(0, -1)),
    files: paths.filter((p) => !p.endsWith('/')),
  };
}

/**
 * `trivy config` (trivy.mts) on the repository, from Trivy's image pinned by digest: the sources mounted read-only,
 * no network (its checks are the ones built into the image, so nothing is downloaded and the same image gives the
 * same findings), the files git sees (what it ignores and the data folder skipped, as Semgrep and CodeQL do).
 * The .git folder is hidden under an empty one: Trivy otherwise asks git whether the tree is dirty, over every file,
 * node_modules included and before any skip (24 s instead of 2 here), and copies branch, commit and author into its
 * report. A .git file (a worktree) points outside the mount, so there's nothing to hide.
 * Compose files get scanboard's own checks (rules/compose, mounted read-only with the schema that tells a Compose file).
 */
const runIac: Runner = async (logFile) => {
  const kinds = Object.values(IAC_KIND).join(', ');
  const target = `infrastructure as code (${kinds})`;
  if (runSync('docker', ['version', '--format', '{{.Server.Version}}']).status !== 0) return unavailable('Docker is not running', target);
  const work = join(project.dirs.data, 'iac');
  mkdirSync(work, { recursive: true });
  const resultsPath = join(work, 'results.json');
  clearResults(resultsPath);
  const ignored = gitIgnored();
  const skipDirs = [...new Set(['.git', ...(project.dataInProject ? [project.dataInProject.replace(/\/$/, '')] : []), ...ignored.dirs])];
  const gitDir = statSync(join(root, '.git'), { throwIfNoEntry: false })?.isDirectory() ?? false;
  const r = await run(
    'docker',
    [
      'run',
      '--rm',
      '--network',
      'none',
      '--mount',
      `type=bind,source=${root},target=/src,readonly`,
      ...(gitDir ? ['--mount', 'type=tmpfs,destination=/src/.git'] : []),
      '--mount',
      `type=bind,source=${work},target=/work`,
      '--mount',
      `type=bind,source=${RULES_DIR},target=/rules,readonly`,
      TRIVY_IMAGE,
      'config',
      // the checks built into the image: nothing to download (there's no network), the same findings each run
      '--skip-check-update',
      '--disable-telemetry',
      '--skip-version-check',
      // and scanboard's for Compose files, which Trivy has none for: the files the schema matches, read as plain YAML
      '--misconfig-scanners',
      IAC_SCANNERS.join(','),
      '--config-check',
      '/rules/compose',
      '--check-namespaces',
      'scanboard',
      '--config-file-schemas',
      '/rules/schemas/compose.json',
      ...skipDirs.flatMap((d) => ['--skip-dirs', d]),
      ...ignored.files.flatMap((f) => ['--skip-files', f]),
      // a sample's stored copy (Dockerfile.fixture, values.yaml.fixture), which nothing builds or deploys: eol skips it too
      '--skip-files',
      '**/*.fixture',
      '--format',
      'json',
      '--output',
      '/work/results.json',
      '/src',
    ],
    { logFile, keepOut: false },
  );
  // trivy exits 0 with findings too (no --exit-code): a failure is a failure
  if (r.status !== 0) return { status: 'error', reason: `trivy config failed: ${tail(r.err)}`, target, findings: [] };
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(resultsPath, 'utf8'));
  } catch (e) {
    return { status: 'error', reason: `trivy config wrote no report: ${(e as Error).message}`, target, findings: [] };
  } finally {
    rmSync(resultsPath, { force: true }); // kept in iac.json, next to the other reports
  }
  const report = checkTrivyReport(parsed);
  if (typeof report === 'string') return { status: 'error', reason: `trivy config: ${report}`, target, findings: [] };
  const reportPath = join(out, 'iac.json');
  writeFileSync(reportPath, JSON.stringify(report, null, 2));
  const found = iacKinds(report);
  const compose = found.includes(IAC_KIND.yaml);
  const texts = new Map<string, string | undefined>();
  const lineOf = (file: string, resource: string) => {
    if (!texts.has(file)) texts.set(file, readIfThere(join(root, file)));
    const text = texts.get(file);
    return text === undefined ? undefined : composeLine(text, resource);
  };
  return withFindings({
    target: found.length
      ? `infrastructure as code: ${found.join(', ')}, with Trivy's built-in checks${compose ? " and scanboard's for Compose" : ''}`
      : `infrastructure as code: none found (${kinds})`,
    tool: `Trivy ${report.Trivy?.Version ?? TRIVY_VERSION}`,
    report: rel(reportPath),
    findings: fromIac(report, codeKeys(root), areas, lineOf),
  });
};

const runSecrets: Runner = async (logFile) => {
  const resultsPath = join(project.dirs.gitleaks, 'results.json');
  clearResults(resultsPath);
  const r = await script(
    'gitleaks',
    imageNames.flatMap((n) => ['--image', n]),
    logFile,
  );
  if (r.status !== 0 && r.status !== 1) return { status: 'error', reason: scriptFailed('gitleaks', r), target: 'secrets', findings: [] };
  const text = readIfThere(resultsPath);
  if (text === undefined) return { status: 'error', reason: 'gitleaks wrote no results', target: 'secrets', findings: [] };
  const results = JSON.parse(text) as GitleaksResults;
  const several = results.scans.filter((s) => s.scan === 'image').length > 1;
  const scanned = results.scans.map((s) => {
    const what = several && s.image ? `${s.scan} \`${s.image}\`` : s.scan;
    return s.skipped ? `${what} (skipped: ${s.skipped})` : what;
  });
  return withFindings({
    target: `git ${scanned.join(', ')}`,
    tool: `gitleaks ${results.gitleaks}`,
    report: rel(join(project.dirs.gitleaks, 'report.md')),
    findings: fromGitleaks(results, areas),
  });
};

const runSemgrep: Runner = async (logFile) => {
  const resultsPath = join(project.dirs.semgrep, 'results.json');
  clearResults(resultsPath);
  const r = await script('semgrep', [], logFile);
  const target = 'the sources, Semgrep registry rulesets';
  if (r.status === 2) return unavailable('Docker is not running', target);
  if (r.status !== 0 && r.status !== 1) return { status: 'error', reason: scriptFailed('Semgrep', r), target, findings: [] };
  const text = readIfThere(resultsPath);
  if (text === undefined) return { status: 'error', reason: 'Semgrep wrote no results', target, findings: [] };
  const results = JSON.parse(text) as SemgrepResults;
  const notes = [
    results.signedIn ? 'signed in' : '',
    results.proOnlyRules.length ? `${results.proOnlyRules.length} rule(s) not run: Pro engine only` : '',
    results.errorFiles ? `${results.errorFiles} file(s) not fully analyzed` : '',
  ].filter(Boolean);
  return withFindings({
    target: `${results.configs.join(' ')} on ${results.scanned} files${notes.length ? ` (${notes.join(', ')})` : ''}`,
    tool: `Semgrep ${results.semgrep}`,
    report: rel(join(project.dirs.semgrep, 'results.sarif')),
    findings: fromSemgrep(results, areas),
  });
};

/** Code quality: SonarQube's issues (sonarqube.mts), the security ones as security findings; the measures come with them. */
const runSonarqube: Runner = async (logFile) => {
  const resultsPath = join(project.dirs.sonarqube, 'results.json');
  clearResults(resultsPath);
  const r = await script('sonarqube', [], logFile);
  const target = 'the sources, SonarQube quality rules';
  if (r.status === 2) return unavailable('Docker is not running', target);
  if (r.status !== 0 && r.status !== 1) return { status: 'error', reason: scriptFailed('SonarQube', r), target, findings: [] };
  const text = readIfThere(resultsPath);
  if (text === undefined) return { status: 'error', reason: 'SonarQube wrote no results', target, findings: [] };
  const results = JSON.parse(text) as SonarqubeResults;
  const languages = Object.entries(results.measures.languages)
    .sort((a, b) => b[1] - a[1])
    .map(([l]) => l)
    .join(', ');
  const notes = [
    results.notRead ? `${results.notRead} more issue(s) SonarQube's API doesn't hand out` : '',
    results.notAnalyzed.length ? `not analyzed: ${results.notAnalyzed.join('; ')}` : '',
  ].filter(Boolean);
  return withFindings({
    target: `${results.measures.ncloc ?? 0} lines of code${languages ? ` (${languages})` : ''}${notes.length ? `; ${notes.join('; ')}` : ''}`,
    tool: `SonarQube ${results.sonarqube}`,
    report: rel(resultsPath),
    findings: fromSonarqube(results, areas),
    quality: {
      measures: results.measures,
      mostComplex: results.mostComplex,
      mostDuplicated: results.mostDuplicated,
      coverageReports: results.coverageReports,
    },
  });
};

/** The query pack codeql.mts used for a language, and when it last checked for a newer one. */
function queryPackNote(language: CodeqlLanguage): string {
  let state: { version?: string; checkedAt?: number };
  try {
    state = JSON.parse(readFileSync(join(project.dirs.codeql, language, 'query-pack.json'), 'utf8')) as typeof state;
  } catch {
    return '';
  }
  if (!state.version) return '';
  const days = state.checkedAt ? Math.floor((Date.now() - state.checkedAt) / 86_400_000) : undefined;
  const checked = state.checkedAt ? `, checked for updates ${new Date(state.checkedAt).toLocaleDateString('en-GB')}` : '';
  const stale =
    days === undefined || days > project.config.codeql.packCheckDays
      ? ` ⚠️ not checked for over ${project.config.codeql.packCheckDays} days: the next scan tries again`
      : '';
  return `query pack ${state.version}${checked}${stale}`;
}

const runCodeql: Runner = async (logFile) => {
  const languages = codeqlLanguages(project.projects, project.workflows);
  const target = 'the sources, security-extended queries';
  // CodeQL has no PHP: said, not left to look like a clean scan (Semgrep's p/php covers it)
  const php = project.projects.some((p) => p.type === 'php');
  const noPhp = 'CodeQL has no PHP analysis: the php projects are covered by Semgrep (p/php)';
  // no language only when every project is php (none at all means JavaScript)
  if (!languages.length) return unavailable(noPhp, target);
  const sarifOf = (l: CodeqlLanguage) => join(project.dirs.codeql, l, 'results.sarif');
  clearResults(...languages.map(sarifOf));
  const r = await script('codeql', ['--report', 'md,html'], logFile);
  if (r.status === 2) return unavailable('CodeQL CLI missing, or another scan running (see its log)', target);
  if (r.status !== 0 && r.status !== 1) return { status: 'error', reason: scriptFailed('CodeQL', r), target, findings: [] };
  const read = languages.map((l) => ({ language: l, loaded: loadFindings(sarifOf(l), root) }));
  // the workflows, beside the projects' languages: codeql.mts goes on without them when their scan fails
  const notAnalyzed = languages.length > 1 ? read.filter((x) => !x.loaded && CODEQL_LANGUAGES[x.language].optional) : [];
  const results = read.filter((x) => !notAnalyzed.includes(x));
  const missing = results.filter((x) => !x.loaded);
  if (missing.length)
    return {
      status: 'error',
      reason: `CodeQL wrote no results for ${missing.map((x) => CODEQL_LANGUAGES[x.language].label).join(', ')}`,
      target,
      findings: [],
    };
  // one language (every node-only repository): worded as in 0.2.0
  const each = results.map(({ language, loaded }) => {
    const files = loaded!.info.filesExtracted ? `${loaded!.info.filesExtracted} files` : '';
    const notes = [files, queryPackNote(language)].filter(Boolean).join(', ');
    return languages.length === 1 ? (notes ? `, ${notes}` : '') : `${CODEQL_LANGUAGES[language].label}${notes ? ` (${notes})` : ''}`;
  });
  // a partial result, as an audit with a project that couldn't be read: the others' findings, and why this one has none
  const partial = notAnalyzed.length
    ? {
        reason: `${notAnalyzed.map((x) => CODEQL_LANGUAGES[x.language].label).join(', ')} not analyzed: CodeQL couldn't build or query ${notAnalyzed.length === 1 ? 'its database' : 'their databases'} (see the log${process.platform === 'win32' ? "; on Windows the execution policy can stop the workflows' extractor, a PowerShell script" : ''})`,
      }
    : {};
  return withFindings({
    ...partial,
    target: `${languages.length === 1 ? `${target}${each[0]}` : `${target}: ${each.join('; ')}`}${php ? `; ${noPhp}` : ''}`,
    tool: `CodeQL ${results.find((x) => x.loaded!.info.codeqlVersion)?.loaded!.info.codeqlVersion ?? ''}`.trim(),
    report: rel(join(project.dirs.codeql, 'results.md')),
    findings: fromCodeql(
      results.flatMap((x) => x.loaded!.findings),
      areas,
    ),
  });
};

/**
 * Runtimes, frameworks and base images against endoflife.date's catalogue (eol.mts): downloaded whole, cached 7 days,
 * so nothing about the project leaves the machine. What was read and what was found go to eol.json.
 */
const runEol: Runner = async () => {
  const target = 'runtimes, frameworks and images';
  const loaded = await loadCatalogue(join(out, 'eol-catalogue.json'));
  if (typeof loaded === 'string') return { status: 'error', reason: loaded, target, findings: [] };
  const files = repositoryFiles(root).map((f) => f.replace(/\\/g, '/'));
  const read = (f: string) => {
    try {
      return readFileSync(join(root, f), 'utf8');
    } catch {
      return undefined;
    }
  };
  const today = new Date().toISOString().slice(0, 10);
  const pins = collectPins(project.projects, files, read, loaded.catalogue);
  const hits = evaluatePins(pins, loaded.catalogue, today);
  const reportFile = join(out, 'eol.json');
  writeFileSync(
    reportFile,
    JSON.stringify(
      { today, catalogue: loaded.catalogue.fetchedAt, pins, hits: hits.map((h) => ({ ...h, product: h.product.name })) },
      null,
      2,
    ),
  );
  const of = new Date(loaded.catalogue.fetchedAt).toISOString().slice(0, 10);
  return withFindings({
    target: `${target}: ${pins.length} version${pins.length === 1 ? '' : 's'} read, endoflife.date of ${of}${loaded.note ? ` (${loaded.note})` : ''}`,
    tool: 'endoflife.date',
    report: rel(reportFile),
    findings: fromEol(hits),
  });
};

/**
 * audit's part for the front-end libraries no lockfile lists (libraries.mts), the whole repository's: the JavaScript
 * files git sees (copies in wwwroot/lib, public/, a theme) and the CDN scripts its pages load, against retire.js's
 * signatures (downloaded, cached a day). Read here, in the process: no tool to install, nothing sent but the
 * signatures' download. No script or page to read: no part, nothing downloaded.
 */
async function auditLibraries(logFile: WriteStream): Promise<AuditPart | undefined> {
  const label = 'front-end libraries';
  const data = project.dataInProject?.replace(/\/$/, '');
  // a WordPress site's core bundles its libraries, updated with it: eol says when core is behind
  const core = project.projects.filter((p) => p.type === 'wordpress').flatMap((p) => wordpressCore(projectDir(p)));
  const under = (f: string, dir: string) => f === dir || f.startsWith(`${dir}/`);
  const files = repositoryFiles(root)
    .map((f) => f.replace(/\\/g, '/'))
    // node_modules is the lockfiles'; Yarn's own release, plugins and PnP loader (.yarn/, .pnp.*) are tooling, not shipped
    .filter(
      (f) =>
        !(data && under(f, data)) &&
        !/(^|\/)(node_modules|\.yarn)\//.test(f) &&
        !/(^|\/)\.pnp\.[^/]+$/.test(f) &&
        !core.some((c) => under(f, c)),
    );
  if (!files.some((f) => SCRIPT_FILE.test(f) || PAGE_FILE.test(f))) return undefined;
  const loaded = await loadSignatures(join(out, 'libraries-signatures.json'));
  if (typeof loaded === 'string') return { project: label, target: label, findings: [], problem: `${label}: ${loaded}` };
  const scan = await scanFiles(
    files,
    (f) => {
      // one open file for the size and the text: a file swapped in between can't slip past the limit
      let fd: number | undefined;
      try {
        fd = openSync(join(root, f), 'r');
        const { size } = fstatSync(fd);
        return size > MAX_BYTES ? { size } : { text: readFileSync(fd, 'utf8') };
      } catch {
        return undefined; // listed by git, gone since (deleted, not committed)
      } finally {
        if (fd !== undefined) closeSync(fd);
      }
    },
    loaded.signatures,
  );
  const reportFile = join(out, 'libraries.json');
  const of = new Date(loaded.signatures.fetchedAt).toISOString().slice(0, 10);
  writeFileSync(
    reportFile,
    JSON.stringify(
      {
        signatures: of,
        scripts: scan.scripts,
        pages: scan.pages,
        tooLarge: scan.tooLarge,
        found: scan.found.map(({ vulnerabilities, ...d }) => ({ ...d, vulnerabilities: vulnerabilities.length })),
      },
      null,
      2,
    ),
  );
  logFile.write(
    scan.found
      .map(
        (d) =>
          `${d.file}${d.line ? `:${d.line}` : ''}: ${d.library} ${d.version} (${d.how}), ${d.vulnerabilities.length} known vulnerabilities\n`,
      )
      .join(''),
  );
  const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
  const libraries = new Set(scan.found.map((d) => `${d.library} ${d.version}`)).size;
  const read = `${plural(scan.scripts, 'script')} and ${plural(scan.pages, 'page')} read, ${plural(libraries, 'library', 'libraries')} recognised`;
  const large = scan.tooLarge.length ? `, ${plural(scan.tooLarge.length, 'file')} over 16 MB left out` : '';
  return {
    project: label,
    target: `${label}: ${read}${large}, retire.js signatures of ${of}${loaded.note ? ` (${loaded.note})` : ''}`,
    tool: 'retire.js signatures',
    report: rel(reportFile),
    findings: fromLibraries(scan.found, areas),
  };
}

const RUNNERS: Record<Check, Runner> = {
  audit: runAudit,
  eol: runEol,
  image: runImage,
  iac: runIac,
  secrets: runSecrets,
  semgrep: runSemgrep,
  codeql: runCodeql,
  sonarqube: runSonarqube,
};
/** The image check and the image secret scan read the image: with --build they wait for it, the others start at once. */
const NEEDS_IMAGE: Check[] = ['image', 'secrets'];

// ---------- running checks: one marker file each, so the report (and another run) can tell

interface Marker {
  pid: number;
  startedAt: number;
}
const markerPath = (c: Check) => join(checksDir, `${c}.running.json`);

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0); // signal 0: only checks that the process exists
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** The checks running now, in this process or another. A marker left by a run that died is removed. */
function runningNow(): Partial<Record<Check, Marker>> {
  const found: Partial<Record<Check, Marker>> = {};
  for (const c of CHECKS) {
    let m: Marker;
    try {
      m = JSON.parse(readFileSync(markerPath(c), 'utf8')) as Marker;
    } catch {
      continue;
    }
    if (isAlive(m.pid)) found[c] = m;
    else rmSync(markerPath(c), { force: true });
  }
  return found;
}

const mine = new Set<Check>();
function markRunning(c: Check, startedAt: number) {
  writeFileSync(markerPath(c), JSON.stringify({ pid: process.pid, startedAt } satisfies Marker));
  mine.add(c);
}
function unmark(c: Check) {
  rmSync(markerPath(c), { force: true });
  mine.delete(c);
}

/** A JSON file, or undefined when it's missing or unreadable (the caller has a default). */
function readJson<T>(path: string): T | undefined {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T;
  } catch {
    return undefined;
  }
}

const version = (JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')) as { version: string }).version;

// ---------- the report: rewritten when a check starts and when it ends

interface Report {
  reportPath: string;
  htmlPath: string;
  jsonPath: string;
  sarifPath: string;
  s: SuppressionCheck;
  results: Partial<Record<Check, CheckResult>>;
  /** the checks the report covers */
  shown: Check[];
}

/** A security finding with its OWASP Top 10:2025 category (owasp.mts), when one applies; a quality finding as it is. */
const withOwasp = <T extends Pick<SecurityFinding, 'check' | 'cwe' | 'quality'>>(f: T): T & { owasp?: string } => {
  const owasp = isSecurity(f) ? owaspOf(f) : undefined;
  return owasp ? { ...f, owasp } : f;
};

function writeReport(): Report {
  // the configured checks, plus any named in this run or running now: a check taken out of "checks" leaves the report
  // (its last result stays in checks/<check>.json, and naming it brings it back)
  const running = runningNow();
  const shown = CHECKS.filter((c) => project.config.checks.includes(c) || selected.includes(c) || running[c]);
  const results: Partial<Record<Check, CheckResult>> = {};
  for (const c of shown) {
    try {
      results[c] = JSON.parse(readFileSync(join(checksDir, `${c}.json`), 'utf8')) as CheckResult;
    } catch {
      // never run: shown as such
    }
  }
  const all = Object.values(results).flatMap((r) => r.findings);
  const checksRun = new Set(
    Object.values(results)
      .filter((r) => r.status === 'clean' || r.status === 'findings')
      .map((r) => r.check),
  );
  const s = applySuppressions(all, project.config.suppressions, new Date().toISOString().slice(0, 10), checksRun);
  s.escalations = applyEscalations(all, project.config.escalations, checksRun);
  const escalated = s.escalations.byId;
  // a finding waiting for a person carries its entry in findings.json, for the assessment and the skill
  const withEscalation = <T extends { id: string }>(f: T): T & { escalation?: Escalation } => {
    const escalation = escalated.get(f.id);
    return escalation ? { ...f, escalation } : f;
  };
  s.open.sort(byPriority);
  s.suppressed.sort((a, b) => byPriority(a.finding, b.finding));

  const startedAt = Object.fromEntries(Object.entries(running).map(([c, m]) => [c, m.startedAt])) as Partial<Record<Check, number>>;
  const generatedAt = Date.now();
  const reportPath = join(out, 'report.md');
  const htmlPath = join(out, 'report.html');
  const jsonPath = join(out, 'findings.json');
  const sarifPath = join(out, 'findings.sarif');
  const fresh = newIds(results);
  const { security, quality, licences } = sides(s);
  const ctx = { generatedAt, commit, dirty, branch, rootFromReport: '../..', running: startedAt, checks: shown };
  writeFileSync(reportPath, renderReport(results, s, ctx));
  writeFileSync(htmlPath, renderHtmlReport(results, s, { ...ctx, root }));
  writeFileSync(
    jsonPath,
    JSON.stringify(
      {
        generatedAt: new Date(generatedAt).toISOString(),
        commit,
        dirty,
        branch,
        checks: shown.map((c) => {
          const r = results[c];
          const runningSince = running[c] ? new Date(running[c].startedAt).toISOString() : undefined;
          if (!r) return { check: c, status: 'not-run', runningSince };
          const { findings, ...rest } = r;
          return { ...rest, ranAt: new Date(r.ranAt).toISOString(), ms: Math.round(r.ms), findings: findings.length, runningSince };
        }),
        open: security.open.map((f) => withEscalation(withOwasp(fresh.has(f.id) ? { ...f, new: true } : f))),
        // code quality (isQuality): never counted for the exit code; a quality check's measures are in its checks[] entry
        quality: quality.open.map((f) => withEscalation(fresh.has(f.id) ? { ...f, new: true } : f)),
        // licences against the policy in "licences" (audit): never counted for the exit code either
        licences: licences.open.map((f) => withEscalation(fresh.has(f.id) ? { ...f, new: true } : f)),
        suppressed: s.suppressed.map(({ finding, suppression }) => ({ ...withEscalation(withOwasp(finding)), suppression })),
        fixed: Object.values(results).flatMap((r) =>
          (r.changes?.fixed ?? []).map((f) => ({
            ...withOwasp(f),
            since: { ...r.changes!.since, ranAt: new Date(r.changes!.since.ranAt).toISOString() },
          })),
        ),
        suppressionProblems: [
          ...s.unused.map((x) => ({ id: x.id, problem: 'matches no current finding' })),
          ...s.expired.map((x) => ({ id: x.id, problem: `expired on ${x.expires}` })),
          ...s.invalid.map((x) => ({ id: x.suppression.id, problem: x.problem })),
        ],
        escalationProblems: [
          ...s.escalations.unused.map((x) => ({ id: x.id, problem: 'matches no current finding' })),
          ...s.escalations.invalid.map((x) => ({ id: x.escalation.id, problem: x.problem })),
        ],
      },
      null,
      2,
    ),
  );
  const tools = Object.fromEntries(CHECKS.map((c) => [c, results[c]?.tool]));
  writeFileSync(sarifPath, JSON.stringify(toSarif(s, version, tools), null, 2));
  return { reportPath, htmlPath, jsonPath, sarifPath, s, results, shown };
}

/** writeReport, or exit 2 with the reason if the reports can't be written (a folder in the way, no permission). */
function writeReportOrExit(): Report {
  try {
    return writeReport();
  } catch (e) {
    console.error(`The report can't be written: ${(e as Error).message}`);
    process.exit(2);
  }
}

// a run that ends early (Ctrl+C, a crash) must not leave the report saying its checks are still running
process.on('exit', () => {
  if (!mine.size) return;
  for (const c of [...mine]) unmark(c);
  try {
    writeReport();
  } catch {
    // nothing more to do on the way out
  }
});
process.on('SIGINT', () => process.exit(130));

// ---------- main

mkdirSync(checksDir, { recursive: true });
mkdirSync(logsDir, { recursive: true });
log(
  reportOnly
    ? 'Security report from the last results'
    : `Security checks: ${selected.join(', ')}, in parallel · ${branch ?? '?'} at ${commit ?? '?'}${dirty ? ' + uncommitted changes' : ''}`,
);

const openLog = (name: string) => createWriteStream(join(logsDir, `${name}.log`), { flags: 'w' });
const closeLog = (s: WriteStream) => new Promise<void>((done) => s.end(done));
const lastLines = (name: string, n = 15) => {
  try {
    return readFileSync(join(logsDir, `${name}.log`), 'utf8')
      .split(/\r?\n/)
      .filter(Boolean)
      .slice(-n);
  } catch {
    return [];
  }
};

let buildFailed = false;
const imageReady: Promise<void> =
  opts.build && needsImage
    ? (async () => {
        // one image after the other (in parallel they'd compete for the CPU and the build cache), each in its own log:
        // build.log, then build-<name>.log
        const many = project.images.length > 1;
        for (const [i, image] of project.images.entries()) {
          const tag = opts.image?.[0] ?? image.name;
          const { context, dockerfile, buildArgs } = image;
          const args = ['build', '--pull', '-t', tag, ...(dockerfile ? ['-f', dockerfile] : []), ...buildArgs, context];
          const logName = i === 0 ? 'build' : `build-${imageSlug(tag)}`;
          const which = many ? ` ${tag}` : '';
          log(`▶ image build${which}: docker ${args.join(' ')} · log ${rel(join(logsDir, `${logName}.log`))}`);
          const start = performance.now();
          const logFile = openLog(logName);
          const r = await run('docker', args, { logFile, keepOut: false });
          await closeLog(logFile);
          if (r.status === 0) log(`✔ image build${which} (${fmt(performance.now() - start)})`);
          else {
            buildFailed = true;
            log(
              `✖ image build${which} failed (exit ${r.status}): the image check and the image secret scan use the previous image, if any`,
            );
            for (const l of lastLines(logName)) console.log(`    ${l}`);
          }
        }
        if (buildFailed && !opts.image) imageNames = scannedImages(project); // <folder>:local, if :latest was never built
      })()
    : Promise.resolve();

// another run already doing a check: leave it to that run rather than racing on the same files
const busy = runningNow();
const blocked = selected.filter((c) => busy[c]);
for (const c of blocked)
  log(
    `✖ ${c}: already running in another process (pid ${busy[c]!.pid}, since ${new Date(busy[c]!.startedAt).toLocaleTimeString('en-GB')})`,
  );

const ranNow: CheckResult[] = [];
async function runCheck(check: Check): Promise<void> {
  if (NEEDS_IMAGE.includes(check)) await imageReady;
  const startedAt = Date.now();
  const start = performance.now();
  // the code this check sees: read when it starts (a full run lasts long enough for a commit in between)
  const at = { commit: git(['rev-parse', '--short', 'HEAD']), dirty: !!git(['status', '--porcelain']) };
  markRunning(check, startedAt);
  writeReportOrExit();
  log(`▶ ${check} · log ${rel(join(logsDir, `${check}.log`))}`);
  const logFile = openLog(check);
  let outcome: Outcome;
  try {
    outcome = await withExploitData(await RUNNERS[check](logFile));
  } catch (e) {
    outcome = { status: 'error', reason: (e as Error).message, target: check, findings: [] };
  }
  await closeLog(logFile);
  const result: CheckResult = { check, ...outcome, ranAt: Date.now(), ...at, ms: performance.now() - start };
  // new and fixed since the check's previous run; before 0.5.0 there's no known file: its last result, if complete
  const knownFile = join(checksDir, `${check}.known.json`);
  const known = readJson<KnownFindings>(knownFile) ?? knownFromResult(readJson<CheckResult>(join(checksDir, `${check}.json`)));
  const compared = compareRuns(known, result);
  if (compared.changes) result.changes = compared.changes;
  if (compared.known && compared.known !== known) writeFileSync(knownFile, JSON.stringify(compared.known, null, 2));
  writeFileSync(join(checksDir, `${check}.json`), JSON.stringify(result, null, 2));
  ranNow.push(result);
  unmark(check);
  writeReportOrExit();
  const c = result.changes;
  const delta = c
    ? [c.new.length ? `${c.new.length} new` : '', c.fixed?.length ? `${c.fixed.length} fixed` : ''].filter(Boolean).join(', ')
    : '';
  const what = `${result.status === 'findings' ? `${result.findings.length} finding(s)` : result.status}${delta ? `, ${delta}` : ''}`;
  log(`${result.status === 'error' ? '✖' : '✔'} ${check}: ${what}${result.reason ? ` (${result.reason})` : ''} (${fmt(result.ms)})`);
  if (result.status === 'error') for (const l of lastLines(check)) console.log(`    ${l}`);
}

// a line now and then, so a quiet terminal doesn't look stuck
const heartbeat = setInterval(() => {
  const now = Date.now();
  const list = [...mine].map((c) => `${c} ${fmt(now - (runningNow()[c]?.startedAt ?? now))}`);
  if (list.length) log(`  still running: ${list.join(', ')}`);
}, 60_000);
heartbeat.unref();

await Promise.all([imageReady, ...selected.filter((c) => !blocked.includes(c)).map(runCheck)]);
clearInterval(heartbeat);

const report = writeReportOrExit();

// the assessment for stakeholders and its VDR, from the findings.json just written: what `scanboard assessment` writes
let assessment: AssessmentFiles;
try {
  const data = readFindingsFile(report.jsonPath);
  if ('problem' in data) throw new Error(data.problem);
  assessment = writeAssessment(project, data);
} catch (e) {
  console.error(`The assessment can't be written: ${(e as Error).message}`);
  process.exit(2);
}

// ---------- summary

console.log('\nChecks:');
// the names in a column: 8 wide, wider when sonarqube is among them
const nameWidth = Math.max(8, ...report.shown.map((c) => c.length));
for (const c of report.shown) {
  const r = report.results[c];
  const now = ranNow.some((x) => x.check === c) ? '' : r ? ` (from ${new Date(r.ranAt).toLocaleString('en-GB')})` : '';
  const state = !r ? 'not run yet' : r.status === 'findings' ? `${r.findings.length} finding(s)` : r.status;
  console.log(`  ${c.padEnd(nameWidth)} ${state}${r?.reason ? `: ${r.reason}` : ''}${now}`);
}
const { s } = report;
const { security, quality, licences } = sides(s);
const fresh = newIds(report.results);
/** "3 · new: 1 · fixed: 2 · suppressed: 1" for one side of the board */
const counts = (side: typeof security, ofSide: (f: { quality?: boolean; licence?: boolean }) => boolean) => {
  const fixed = Object.values(report.results)
    .flatMap((r) => r.changes?.fixed ?? [])
    .filter(ofSide).length;
  const freshOpen = side.open.filter((f) => fresh.has(f.id)).length;
  return `${side.open.length}${freshOpen ? ` · new: ${freshOpen}` : ''}${fixed ? ` · fixed: ${fixed}` : ''}${side.suppressed.length ? ` · suppressed: ${side.suppressed.length}` : ''}`;
};
console.log(`\nOpen findings: ${counts(security, isSecurity)}`);
for (const f of security.open.slice(0, 15))
  console.log(
    `  ${f.id}  ${f.severity.padEnd(8)} ${f.area.padEnd(15)} ${f.title} · ${f.location}${f.kev ? '  (exploited)' : ''}${fresh.has(f.id) ? '  (new)' : ''}${s.escalations?.byId.has(f.id) ? '  (escalated)' : ''}`,
  );
if (security.open.length > 15) console.log(`  … and ${security.open.length - 15} more in the report`);
if (quality.open.length || quality.suppressed.length || report.shown.some((c) => isQualityCheck(c) && report.results[c]))
  console.log(
    `\nCode quality findings: ${counts(quality, isQuality)} (in the report's Code quality section; not counted for the exit code)`,
  );
if (licences.open.length || licences.suppressed.length || project.config.licences)
  console.log(`\nLicence findings: ${counts(licences, isLicence)} (in the report's Licences section; not counted for the exit code)`);
const exploited = security.open.filter((f) => f.kev).length;
if (exploited) console.log(`\n🔥 ${exploited} known to be exploited (${KEV_NOTE}).`);
if (security.open.some((f) => f.rotate))
  console.log('\n🔑 Secrets to rotate: see the report. Removing a committed or shipped key does not undo the exposure.');
const waiting = s.escalations?.byId.size ?? 0;
if (waiting) console.log(`\n👤 ${waiting} escalated, waiting for a person: see Escalated in the report.`);
const problems = s.unused.length + s.expired.length + s.invalid.length;
if (problems) console.log(`\n${problems} problem(s) in "suppressions" in ${CONFIG_FILE}: see the end of the report.`);
const escalationProblems = (s.escalations?.unused.length ?? 0) + (s.escalations?.invalid.length ?? 0);
if (escalationProblems) console.log(`\n${escalationProblems} problem(s) in "escalations" in ${CONFIG_FILE}: see the end of the report.`);
console.log(`\nReport:   ${report.htmlPath}${opts.open ? '' : '   (--open opens it in the browser)'}`);
console.log(`          ${report.reportPath}   (Ctrl+Shift+V in VS Code for the preview)`);
console.log(
  `          ${assessment.htmlPath}   (the assessment for stakeholders${opts.open ? '' : ': --open opens it too'}; also assessment.md)`,
);
console.log(`Findings: ${report.jsonPath}`);
console.log(`          ${report.sarifPath}   (SARIF)`);
console.log(`          ${assessment.cdxPath}   (CycloneDX VDR)`);
if (ranNow.length) console.log(`Logs:     ${logsDir}\n`);
log(`Done in ${fmt(elapsed())}`);
if (opts.open) {
  // one after the other, the board last: the tab left in front
  await openInBrowser(assessment.htmlPath);
  await openInBrowser(report.htmlPath);
}

// ---------- the baseline and the exit code

const baselinePath = join(out, 'baseline.json');
let baseline = readJson<Baseline>(baselinePath);
if (opts['save-baseline']) {
  const at = { savedAt: new Date().toISOString(), commit, dirty };
  const r = saveBaseline(baseline, report.results, at);
  // nothing complete to accept: no file, or a later --baseline would read an empty one as a real baseline
  if (r.saved.length) {
    baseline = r.baseline;
    writeFileSync(baselinePath, JSON.stringify(baseline, null, 2));
  }
  console.log(
    r.saved.length
      ? `\nBaseline saved (${rel(baselinePath)}): the current findings of ${r.saved.join(', ')} are accepted; --baseline counts only others.`
      : '\nBaseline not saved: no check has a complete result yet.',
  );
}
const exitRule: ExitRule = {
  failOn,
  exploited: failOnExploited,
  baseline: opts.baseline ? (baseline ?? { savedAt: '', checks: {} }) : undefined,
};
const counted = countedForExit(s.open, exitRule);
// with "exploited": vulnerabilities whose check didn't read KEV when it ran can't be told from the ones that count
const untold = notCheckedForKev(s.open, exitRule, report.results);
if (opts.baseline && !baseline)
  console.log('\nNo baseline yet: every open finding counts (scanboard --save-baseline accepts the current ones).');
// ", high or above", ", known to be exploited", ", high or above or known to be exploited"; note: every one counts
const which =
  failOn === 'note'
    ? ''
    : `, ${[failOn ? `${failOn} or above` : '', failOnExploited ? 'known to be exploited' : ''].filter(Boolean).join(' or ')}`;
if (opts['fail-on'] || opts.baseline)
  console.log(
    `\nFor the exit code: ${counted.length} of ${security.open.length} open finding(s)${which}${opts.baseline && baseline ? `, not in the baseline of ${new Date(baseline.savedAt).toLocaleString('en-GB')}` : ''}.`,
  );
if (untold.length) {
  const checks = CHECKS.filter((c) => untold.some((f) => f.check === c));
  console.error(
    `\n✖ --fail-on exploited can't tell for ${untold.length} open vulnerabilit${untold.length === 1 ? 'y' : 'ies'} of ${checks.join(', ')}: KEV wasn't read when ${checks.length === 1 ? 'it' : 'they'} ran (the check's line in the report says why; a result from an earlier version has none). Run again: scanboard ${checks.join(' ')}`,
  );
}

const failed = ranNow.some((r) => r.status === 'error') || buildFailed || blocked.length > 0;
process.exit(failed || untold.length ? 2 : counted.length ? 1 : 0);
