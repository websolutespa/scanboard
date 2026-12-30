/**
 * Code quality from SonarQube Community Build, in Docker (no local install): the issues of the files git sees
 * (maintainability, reliability and security), and SonarQube's measures of the code.
 *
 *   scanboard tool sonarqube                  # scan, read the results, stop the server if this scan started it
 *   scanboard tool sonarqube --keep-server    # the same, the server left running (as "sonarqube.keepServer": true)
 *   scanboard tool sonarqube --open           # start the server, open this repository's project in the browser
 *   scanboard tool sonarqube --stop           # stop the server
 *
 * The server, shared by every repository on the machine, and the scanner: sonarqube-server.mts. Security issues are
 * read too: SonarQube finds some that Semgrep and CodeQL don't, and `scanboard` reports them as security findings.
 * Security hotspots aren't: they're code to review, not issues (Community Build has no taint analysis either).
 * Settings: sonarqube.exclusions (tracked files SonarQube leaves out; git-ignored ones are already out) and
 * sonarqube.keepServer in scanboard.json; areas.tests decides what SonarQube reads as tests.
 *
 * A repository with dotnet projects is analyzed by SonarScanner for .NET instead, on this machine (C# and VB.NET need a
 * build, with the project's own SDK and NuGet feeds): a copy of the files git sees is built in the data folder, so the
 * repository gets no bin/, obj/ or .sonarqube/, and the scanner analyzes the copy's other files too. Without the .NET
 * SDK, or when no dotnet project builds, the SonarScanner CLI runs as for any repository, and the results say what
 * wasn't analyzed and why.
 *
 * Nothing leaves the machine: the server and the scanner run locally, telemetry and the update centre off; the two
 * images (SonarQube's, and Node.js' for the scanner) come from Docker Hub, pinned by digest, the SonarScanner CLI from
 * SonarSource (sonar-scanner.mts: once, pinned by SHA-256), SonarScanner for .NET from nuget.org (once, at its pinned
 * version), and their Java from the SonarQube server. The sources are mounted read-only.
 *
 * Coverage comes from the reports the project's tests wrote (sonarqube.coverage, LCOV or Cobertura): scanboard doesn't
 * run the tests. They're merged into one SonarQube generic coverage report, <dataDir>/sonarqube/coverage/coverage.xml,
 * which covers every language (JavaScript, TypeScript, Python, C#, ...), and a report older than files it covers is
 * said to be.
 *
 * Output in <dataDir>/sonarqube/: results.json (the issues and the measures, for `scanboard`; a hash of each issue's
 * code, never the code itself). Exit code: 0 clean · 1 issues · 2 usage error or Docker not running · 3 SonarQube
 * failed.
 */
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { createSteps, fmt, openInBrowser } from './cli-steps.mjs';
import { codeKeys } from './code-key.mjs';
import { loadProjectOrExit, repositoryFiles } from './config.mjs';
import { areaOfFile } from './findings.mjs';
import { installedScanner, installScanner, isScannerArch } from './sonar-scanner.mjs';
import {
  backoff,
  buildOutputGlobs,
  COVERAGE_FILE,
  coverageText,
  createServer,
  docker,
  dotnetBeginArgs,
  dotnetBuildArgs,
  genericCoverageXml,
  mergeCoverage,
  readCoverage,
  METRICS,
  projectKey,
  readIssues,
  readMeasures,
  removeServer,
  scannerRunArgs,
  SERVER,
  serverLogs,
  serverPort,
  serverState,
  serverStatus,
  sleep,
  SonarApi,
  SONAR_SCANNER_DOTNET_VERSION,
  SONAR_SCANNER_IMAGE,
  SONAR_SCANNER_VERSION,
  SONARQUBE_IMAGE,
  SONARQUBE_VERSION,
  startServer,
  stopServer,
  newPassword,
  type CoverageReport,
  type FileCoverage,
  type RawIssue,
  type RawRule,
  type SonarFileMeasure,
  type SonarqubeResults,
} from './sonarqube-server.mjs';

const USAGE = `Usage: scanboard tool sonarqube [--keep-server | --open | --stop]

  --keep-server   leave the SonarQube server running after the scan (default: stopped, if this scan started it)
  --open          no scan: start the server and open this repository's project in the browser (left running)
  --stop          no scan: stop the server
  -h, --help`;

let args: { 'keep-server'?: boolean; open?: boolean; stop?: boolean; help?: boolean };
try {
  args = parseArgs({
    options: {
      'keep-server': { type: 'boolean' },
      open: { type: 'boolean' },
      stop: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  }).values;
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (args.help) {
  console.log(USAGE);
  process.exit(0);
}
if ([args['keep-server'], args.open, args.stop].filter(Boolean).length > 1) {
  console.error(`Give one of --keep-server, --open and --stop.\n\n${USAGE}`);
  process.exit(2);
}

const project = loadProjectOrExit();
const { root } = project;
const out = project.dirs.sonarqube;
const key = projectKey(root);
const keepServer = !!args['keep-server'] || !!args.open || project.config.sonarqube.keepServer;
/** how long a server may take to start: about 30 s measured, more on a first start or a busy machine */
const START_TIMEOUT_MS = 180_000;
/** how long the server may take to process an analysis: seconds measured */
const PROCESSING_TIMEOUT_MS = 600_000;
/** what api/issues/search hands out at most (page × page size) */
const ISSUES_LIMIT = 10_000;
const PAGE = 500;

/** A failure that ends the scan with this exit code (after the server is stopped, if this scan started it). */
class Failure extends Error {
  constructor(
    message: string,
    readonly code = 3,
  ) {
    super(message);
  }
}

if (docker(['version', '--format', '{{.Server.Version}}']).status !== 0) {
  console.error('Docker is not running: SonarQube runs in containers (sonarqube, and node for its scanner).');
  process.exit(2);
}

if (args.stop) {
  const state = serverState();
  if (!state.exists || !state.running) console.log('The SonarQube server is not running.');
  else {
    const r = stopServer();
    if (r.status !== 0) {
      console.error(`Couldn't stop the SonarQube server: ${r.stderr.trim()}`);
      process.exit(3);
    }
    console.log('SonarQube server stopped.');
  }
  process.exit(0);
}

const { log, step, elapsed } = createSteps(args.open ? 1 : 4);

/** Pulls an image unless it's there (pinned by digest: what's there is what's wanted). */
function ensureImage(image: string): void {
  if (docker(['image', 'inspect', image, '--format', '{{.Id}}']).status === 0) return;
  log(`  pulling ${image.replace(/@.*/, '')} (once: it's pinned)`);
  const r = docker(['pull', '--quiet', image]);
  if (r.status !== 0) throw new Failure(`couldn't pull ${image}: ${r.stderr.trim()}`);
}

/**
 * The SonarScanner CLI's folder, downloaded once, for the architecture of the image it runs in: Docker's, whatever this
 * process's is (or DOCKER_DEFAULT_PLATFORM's).
 */
async function ensureScanner(): Promise<string> {
  ensureImage(SONAR_SCANNER_IMAGE);
  const arch = docker(['image', 'inspect', SONAR_SCANNER_IMAGE, '--format', '{{.Architecture}}']).stdout.trim();
  if (!isScannerArch(arch)) throw new Failure(`there's no SonarScanner for Docker's architecture here (${arch || 'unknown'})`);
  if (!installedScanner(out, arch).installed)
    log(`  downloading SonarScanner ${SONAR_SCANNER_VERSION} for ${arch} (once, about 60 MB, from binaries.sonarsource.com)`);
  try {
    return await installScanner(out, arch);
  } catch (e) {
    throw new Failure((e as Error).message);
  }
}

/** The server stops when this process ends, if this scan started it and it isn't to be kept: whatever ends it. */
let stopWhenDone = false;
process.on('exit', () => {
  if (!stopWhenDone) return;
  log('Stopping the SonarQube server (this scan started it; "sonarqube.keepServer": true leaves it running)');
  stopServer();
});
process.on('SIGINT', () => process.exit(130));

/** Waits until the server answers UP, asks for a migration, says DOWN or stops; undefined on timeout. */
async function waitForServer(base: string): Promise<string | undefined> {
  const until = Date.now() + START_TIMEOUT_MS;
  for (let i = 0; Date.now() < until; i++) {
    const s = await serverStatus(base);
    if (s && ['UP', 'DB_MIGRATION_NEEDED', 'DOWN'].includes(s.status)) return s.status;
    if (!s && !serverState().running) return 'EXITED';
    await sleep(backoff(i));
  }
  return undefined;
}

interface Server {
  api: SonarApi;
  base: string;
  password: string;
}

/**
 * The server up, from this scan's image, logged in as admin: created, started or recreated as needed (once: a
 * second problem is a failure). A server from another image, asking for a migration, or whose password doesn't work
 * any more, is removed with its data and created again: nothing of value lives in it.
 */
async function ensureServer(): Promise<Server> {
  ensureImage(SONARQUBE_IMAGE);
  let state = serverState();
  const recreate = (why: string) => {
    log(`  ${why}: removing the server and its data, to create it again (scanboard keeps the history, not SonarQube)`);
    removeServer();
    state = { exists: false };
  };
  if (state.exists && state.image !== SONARQUBE_IMAGE)
    recreate(
      `the server runs ${state.image?.replace(/@.*/, '') ?? 'an image scanboard did not label'}, this scanboard SonarQube ${SONARQUBE_VERSION}`,
    );
  for (let attempt = 0; ; attempt++) {
    const again = attempt === 0;
    if (!state.exists) {
      const created = createServer(newPassword());
      if (!created.ok && !created.conflict) throw new Failure(`couldn't create the SonarQube server: ${created.reason}`);
      if (created.ok) {
        stopWhenDone = !keepServer;
        log(`  created the server (SonarQube ${SONARQUBE_VERSION}); the first start takes a minute`);
      } else log('  another scan is creating the server: waiting for it');
      state = serverState();
    } else if (!state.running) {
      const r = startServer();
      if (r.status !== 0) throw new Failure(`couldn't start the SonarQube server: ${r.stderr.trim()}`);
      stopWhenDone = !keepServer;
      log('  started the server (it was stopped)');
    } else log('  the server is running');

    const port = serverPort();
    if (!port) throw new Failure(`the SonarQube server publishes no port (docker port ${SERVER} 9000/tcp)`);
    const base = `http://127.0.0.1:${port}`;
    const status = await waitForServer(base);
    if (status === 'DB_MIGRATION_NEEDED' && again) {
      recreate('its database is from another SonarQube version (the embedded one cannot be upgraded)');
      continue;
    }
    if (status !== 'UP')
      throw new Failure(
        `the SonarQube server ${status === undefined ? `didn't start within ${fmt(START_TIMEOUT_MS)}` : `is ${status}`}. Its last log lines:\n${serverLogs()}`,
      );

    const password = state.password ?? '';
    const api = new SonarApi(base, 'admin', password);
    if (password && (await api.valid())) return { api, base, password };
    // just created: still admin/admin until the password is set (or a scan stopped before it could set it)
    const initial = new SonarApi(base, 'admin', 'admin');
    if (password && (await initial.valid())) {
      await initial.call('POST', 'api/users/change_password', { login: 'admin', previousPassword: 'admin', password });
      return { api, base, password };
    }
    if (!again) throw new Failure("can't log in to the SonarQube server, even after creating it again");
    recreate("its admin password isn't the one scanboard set");
  }
}

/** The last analysis task the server has for the project, if any: the one to wait for is a newer one. */
async function lastTask(api: SonarApi): Promise<string | undefined> {
  try {
    const r = await api.call<{ current?: { id: string } }>('GET', 'api/ce/component', { component: key });
    return r.current?.id;
  } catch {
    return undefined; // no project yet: its first scan
  }
}

/** Waits for the server to finish processing the analysis the scanner just sent (a task newer than `before`). */
async function waitForProcessing(api: SonarApi, before: string | undefined): Promise<{ executedAt?: string; ms?: number }> {
  const until = Date.now() + PROCESSING_TIMEOUT_MS;
  for (let i = 0; Date.now() < until; i++) {
    const r = await api.call<{
      queue: unknown[];
      current?: { id: string; status: string; errorMessage?: string; executedAt?: string; executionTimeMs?: number };
    }>('GET', 'api/ce/component', { component: key });
    const c = r.current;
    if (!r.queue.length && c && c.id !== before) {
      if (c.status !== 'SUCCESS')
        throw new Failure(`SonarQube's processing of the analysis ended ${c.status}: ${c.errorMessage ?? 'no message'}`);
      return { executedAt: c.executedAt, ms: c.executionTimeMs };
    }
    await sleep(backoff(i));
  }
  throw new Failure(`SonarQube didn't process the analysis within ${fmt(PROCESSING_TIMEOUT_MS)}`);
}

/** The ten files with the highest value of a metric, highest first. */
async function topFiles(api: SonarApi, metric: string): Promise<SonarFileMeasure[]> {
  const r = await api.call<{ components: { path?: string; measures: { metric: string; value?: string }[] }[] }>(
    'GET',
    'api/measures/component_tree',
    {
      component: key,
      qualifiers: 'FIL',
      metricKeys: metric,
      s: 'metric',
      metricSort: metric,
      asc: 'false',
      ps: 10,
      metricSortFilter: 'withMeasuresOnly',
    },
  );
  return r.components
    .map((c) => ({ file: c.path ?? '', value: Number(c.measures.find((m) => m.metric === metric)?.value) }))
    .filter((f) => f.file && f.value > 0);
}

async function readResults(
  api: SonarApi,
  version: string,
  scanner: string,
  coverage: CoverageReport[],
  executedAt?: string,
): Promise<SonarqubeResults> {
  const issues: RawIssue[] = [];
  const rules: RawRule[] = [];
  let total = 0;
  for (let p = 1; p * PAGE <= ISSUES_LIMIT; p++) {
    const r = await api.call<{ total?: number; paging?: { total: number }; issues: RawIssue[]; rules?: RawRule[] }>(
      'GET',
      'api/issues/search',
      {
        components: key,
        impactSoftwareQualities: 'MAINTAINABILITY,RELIABILITY,SECURITY',
        issueStatuses: 'OPEN,CONFIRMED',
        additionalFields: 'rules',
        ps: PAGE,
        p,
      },
    );
    total = r.paging?.total ?? r.total ?? 0;
    issues.push(...r.issues);
    rules.push(...(r.rules ?? []));
    if (!r.issues.length || issues.length >= total) break;
  }
  const measured = await api.call<{ component: { measures: { metric: string; value?: string }[] } }>('GET', 'api/measures/component', {
    component: key,
    metricKeys: METRICS.join(','),
  });
  const measures = readMeasures(measured.component.measures);
  // without a report SonarQube counts every line as uncovered: a 0% that measures nothing
  if (!coverage.some((r) => !r.problem)) {
    delete measures.coverage;
    delete measures.linesToCover;
    delete measures.uncoveredLines;
  }
  return {
    sonarqube: version,
    scanner,
    projectKey: key,
    analyzedAt: executedAt,
    measures,
    mostComplex: await topFiles(api, 'cognitive_complexity'),
    mostDuplicated: await topFiles(api, 'duplicated_lines'),
    issues: readIssues(issues, rules, key, codeKeys(root)),
    notRead: Math.max(0, total - issues.length),
    notAnalyzed,
    coverageReports: coverage,
  };
}

// ---------- coverage: the reports the tests wrote, as one report for the scanner

/**
 * Each report of sonarqube.coverage (LCOV or Cobertura), read and written as one generic coverage report
 * (genericCoverageXml) into coverage/coverage.xml in the output folder: SonarQube imports that for every language. A
 * relative path in a report is the test runner's: from Cobertura's <source> folders, the folder holding the report's
 * folder (coverage/'s parent, where the tests ran), else the repository's root. Kept: the files git sees, tests aside
 * (a file outside the repository, or the build's generated code under obj/, isn't analyzed).
 */
function prepareCoverage(): { file?: string; reports: CoverageReport[] } {
  const dir = join(out, 'coverage');
  rmSync(dir, { recursive: true, force: true });
  const reports: CoverageReport[] = [];
  const configured = project.config.sonarqube.coverage;
  if (!configured.length) return { reports };
  const seen = new Set(repositoryFiles(root));
  const merged = new Map<string, FileCoverage>();
  for (const path of configured) {
    const abs = resolve(root, path);
    let text: string;
    let written: number;
    try {
      text = readFileSync(abs, 'utf8');
      written = statSync(abs).mtimeMs;
    } catch {
      reports.push({ path, problem: 'not found (run the tests with coverage first)' });
      continue;
    }
    const read = readCoverage(text);
    if (!read) {
      reports.push({ path, problem: 'neither LCOV nor Cobertura XML' });
      continue;
    }
    const bases = [...read.sources.map((s) => resolve(root, s.replace(/\\/g, '/'))), dirname(dirname(abs)), root];
    const locate = (file: string) => {
      const p = file.replace(/\\/g, '/');
      for (const candidate of isAbsolute(p) ? [p] : bases.map((b) => resolve(b, p))) {
        const r = relative(root, candidate).replace(/\\/g, '/');
        if (seen.has(r) && areaOfFile(r, project.config.areas) !== 'tests') return r;
      }
      return undefined;
    };
    const files = new Set<string>();
    for (const [file, lines] of read.files) {
      const r = locate(file);
      if (!r) continue;
      files.add(r);
      mergeCoverage(merged, r, lines);
    }
    if (!files.size) {
      reports.push({ path, format: read.format, problem: 'none of its files is in the repository (tests aside)' });
      continue;
    }
    const changedSince = [...files].filter((f) => statSync(join(root, f)).mtimeMs > written).length;
    reports.push({ path, format: read.format, files: files.size, changedSince });
  }
  if (!merged.size) return { reports };
  mkdirSync(dir, { recursive: true });
  const file = join(dir, COVERAGE_FILE);
  // SonarQube's count: "a\nb\n" has 3 lines
  const lineCount = (f: string) => readFileSync(join(root, f), 'utf8').split('\n').length;
  writeFileSync(file, genericCoverageXml(merged, lineCount));
  return { file, reports };
}

// ---------- C# and VB.NET: SonarScanner for .NET on a copy of the repository

const dotnetProjects = project.projects.filter((p) => p.type === 'dotnet');
/** what this scan couldn't analyze, and why: for the results */
const notAnalyzed: string[] = [];
const firstLine = (s: string) => s.trim().split(/\r?\n/)[0] ?? '';

/** A reason the .NET path can't run here: the CLI scanner runs instead, and notAnalyzed says why. */
class NoDotnet extends Error {}

/** SonarScanner for .NET at its pinned version, installed once into the data folder (from nuget.org); its targets file. */
function dotnetScanner(): { exe: string; targets: string } {
  const dir = join(out, `scanner-dotnet-${SONAR_SCANNER_DOTNET_VERSION}`);
  const exe = join(dir, process.platform === 'win32' ? 'dotnet-sonarscanner.exe' : 'dotnet-sonarscanner');
  if (!existsSync(exe)) {
    log(`  installing SonarScanner for .NET ${SONAR_SCANNER_DOTNET_VERSION} (once, from nuget.org)`);
    rmSync(dir, { recursive: true, force: true });
    const r = spawnSync(
      'dotnet',
      ['tool', 'install', 'dotnet-sonarscanner', '--version', SONAR_SCANNER_DOTNET_VERSION, '--tool-path', dir],
      {
        encoding: 'utf8',
      },
    );
    if (r.status !== 0 || !existsSync(exe))
      throw new NoDotnet(`SonarScanner for .NET couldn't be installed (${firstLine(r.stderr || r.stdout || String(r.error?.message))})`);
  }
  const targets = findFile(join(dir, '.store'), 'SonarQube.Integration.targets');
  if (!targets)
    throw new NoDotnet(`SonarScanner for .NET in ${dir} has no SonarQube.Integration.targets: delete the folder to install it again`);
  return { exe, targets };
}

function findFile(dir: string, name: string): string | undefined {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return undefined;
  }
  for (const e of entries) {
    const path = join(dir, e.name);
    if (e.isFile() && e.name === name) return path;
    if (e.isDirectory()) {
      const found = findFile(path, name);
      if (found) return found;
    }
  }
  return undefined;
}

/** The files git sees (tracked and untracked, not ignored), as they are now, copied to `dest`; the data folder left out. */
function copyRepository(files: string[], dest: string): void {
  rmSync(dest, { recursive: true, force: true });
  const data = project.dataInProject?.replace(/\/$/, '');
  for (const f of files) {
    if (data && (f === data || f.startsWith(`${data}/`))) continue;
    const from = join(root, f);
    try {
      if (!statSync(from).isFile()) continue; // a submodule
    } catch {
      continue; // deleted, not yet staged
    }
    mkdirSync(dirname(join(dest, f)), { recursive: true });
    copyFileSync(from, join(dest, f));
  }
}

/**
 * The analysis of everything, C# and VB.NET included: begin, a build of each dotnet project in the copy, end. False when
 * it can't run (no SDK, the scanner not installable, no project built): the CLI scanner runs instead.
 */
function dotnetScan(hostUrl: string, token: string, coverage: string | undefined): boolean {
  const all = 'C# and VB.NET';
  if (spawnSync('dotnet', ['--version'], { encoding: 'utf8' }).status !== 0) {
    notAnalyzed.push(`${all}: the .NET SDK isn't installed (SonarScanner for .NET builds the projects)`);
    return false;
  }
  let scanner;
  try {
    scanner = dotnetScanner();
  } catch (e) {
    if (!(e instanceof NoDotnet)) throw e;
    notAnalyzed.push(`${all}: ${e.message}`);
    return false;
  }
  const base = join(out, 'dotnet');
  const copy = join(base, 'src');
  const work = join(base, 'work');
  const env = {
    ...process.env,
    DOTNET_CLI_TELEMETRY_OPTOUT: process.env.DOTNET_CLI_TELEMETRY_OPTOUT ?? '1',
    DOTNET_NOLOGO: '1',
    // its Java, analyzers and engine, kept between scans
    SONAR_USER_HOME: join(base, 'home'),
  };
  // the token by the environment only, as SonarScanner for .NET reads it
  const scannerEnv = { ...env, SONARQUBE_SCANNER_PARAMS: JSON.stringify({ 'sonar.token': token }) };
  try {
    const files = repositoryFiles(root);
    copyRepository(files, copy);
    rmSync(work, { recursive: true, force: true });
    mkdirSync(work, { recursive: true });
    const exclusions = [...project.config.sonarqube.exclusions, ...buildOutputGlobs(files.filter((f) => /\.(cs|fs|vb)proj$/.test(f)))];
    const begin = dotnetBeginArgs({ key, name: basename(root) || key, hostUrl, copy, exclusions, coverage });
    log(`$ dotnet-sonarscanner ${begin.join(' ')}`);
    const b = spawnSync(scanner.exe, begin, { cwd: work, env: scannerEnv, stdio: ['ignore', 'inherit', 'inherit'] });
    if (b.status !== 0) throw new Failure(`SonarScanner for .NET's begin step exited with ${b.status ?? b.signal ?? b.error?.message}`);
    let built = 0;
    for (const p of dotnetProjects) {
      const args = dotnetBuildArgs(join(copy, p.path), scanner.targets, join(work, '.sonarqube'));
      log(`$ dotnet ${args.join(' ')}`);
      const r = spawnSync('dotnet', args, { cwd: work, env, stdio: ['ignore', 'inherit', 'inherit'] });
      if (r.status === 0) built++;
      else notAnalyzed.push(`${all} of dotnet ${p.path}: it didn't build (the errors are in the log)`);
    }
    if (!built) {
      log('  no dotnet project built: the other files are analyzed without them');
      return false;
    }
    log('$ dotnet-sonarscanner end');
    const e = spawnSync(scanner.exe, ['end'], { cwd: work, env: scannerEnv, stdio: ['ignore', 'inherit', 'inherit'] });
    if (e.status !== 0) throw new Failure(`SonarScanner for .NET's end step exited with ${e.status ?? e.signal ?? e.error?.message}`);
    return true;
  } finally {
    // the copy and its build: rebuilt at each scan (the scanner, its Java and caches stay)
    rmSync(copy, { recursive: true, force: true });
    rmSync(work, { recursive: true, force: true });
  }
}

// ---------- main

async function main(): Promise<number> {
  if (args.open) {
    const server = await step('SonarQube server', ensureServer);
    const exists = await server.api
      .call('GET', 'api/components/show', { component: key })
      .then(() => true)
      .catch(() => false);
    const url = exists ? `${server.base}/dashboard?id=${encodeURIComponent(key)}` : server.base;
    console.log(`\nSonarQube: ${url}`);
    console.log(`Log in as admin, password ${server.password} (the server answers on this machine only).`);
    if (!exists) console.log(`No analysis of this repository yet: scanboard tool sonarqube makes one.`);
    console.log('It stays running: scanboard tool sonarqube --stop stops it.\n');
    await openInBrowser(url);
    return 0;
  }

  const resultsPath = join(out, 'results.json');
  mkdirSync(out, { recursive: true });
  rmSync(resultsPath, { force: true }); // a failed run must not leave the previous results looking current
  log(
    `SonarQube scan · project ${key} · SonarQube ${SONARQUBE_VERSION}, ${dotnetProjects.length ? `SonarScanner for .NET ${SONAR_SCANNER_DOTNET_VERSION} (dotnet projects)` : `SonarScanner ${SONAR_SCANNER_VERSION}`}`,
  );

  const server = await step('SonarQube server', ensureServer);

  let scanner = SONAR_SCANNER_VERSION;
  let coverage: CoverageReport[] = [];
  const before = await step('Scan', async () => {
    const previous = await lastTask(server.api);
    const prepared = prepareCoverage();
    coverage = prepared.reports;
    for (const r of coverage)
      log(
        r.problem
          ? `  coverage: ${r.path} ${r.problem}`
          : `  coverage: ${r.path} (${r.format}), ${r.files} file(s)${r.changedSince ? `, ${r.changedSince} changed since it was written` : ''}`,
      );
    // a token for this scan alone, revoked whatever happens
    const name = `scanboard-${key}-${Date.now()}`;
    const { token } = await server.api.call<{ token: string }>('POST', 'api/user_tokens/generate', { name, type: 'GLOBAL_ANALYSIS_TOKEN' });
    try {
      if (dotnetProjects.length && dotnetScan(server.base, token, prepared.file)) {
        scanner = `SonarScanner for .NET ${SONAR_SCANNER_DOTNET_VERSION}`;
        return previous;
      }
      const dockerArgs = scannerRunArgs({
        root,
        scanner: await ensureScanner(),
        key,
        exclusions: project.config.sonarqube.exclusions,
        tests: project.config.areas.tests,
        dataInProject: project.dataInProject,
        coverageDir: prepared.file && dirname(prepared.file),
      });
      log(`$ docker ${dockerArgs.join(' ')}`);
      // the token by name only (-e SONAR_TOKEN): never on a command line
      const r = spawnSync('docker', dockerArgs, {
        cwd: root,
        env: { ...process.env, SONAR_TOKEN: token },
        stdio: ['ignore', 'inherit', 'inherit'],
      });
      if (r.status !== 0) throw new Failure(`the scanner exited with ${r.status ?? r.signal ?? r.error?.message}`);
    } finally {
      await server.api
        .call('POST', 'api/user_tokens/revoke', { name })
        .catch((e: Error) => log(`  ⚠ couldn't revoke the scan's token: ${e.message}`));
    }
    return previous;
  });

  const done = await step('Server processing', () => waitForProcessing(server.api, before));
  if (done.ms !== undefined) log(`  processed in ${fmt(done.ms)}`);

  const version = (await serverStatus(server.base))?.version ?? SONARQUBE_VERSION;
  const results = await step('Read results', async () => {
    const r = await readResults(server.api, version, scanner, coverage, done.executedAt);
    writeFileSync(resultsPath, JSON.stringify(r, null, 2));
    return r;
  });

  const m = results.measures;
  const langs = Object.entries(m.languages)
    .sort((a, b) => b[1] - a[1])
    .map(([l, n]) => `${l} ${n}`)
    .join(', ');
  console.log(
    `\n${results.issues.length} issue(s)${results.notRead ? ` (and ${results.notRead} more SonarQube's API doesn't hand out)` : ''} in ${m.ncloc ?? 0} lines of code${langs ? ` (${langs})` : ''}`,
  );
  console.log(
    `Maintainability ${m.ratings.maintainability ?? '—'} · reliability ${m.ratings.reliability ?? '—'} · security ${m.ratings.security ?? '—'} · duplication ${m.duplicatedLinesDensity ?? 0}% · cognitive complexity ${m.cognitiveComplexity ?? 0} · technical debt ${m.technicalDebtMinutes ?? 0} min`,
  );
  const covered = coverageText(m, results.coverageReports);
  if (covered) console.log(`Coverage: ${covered}`);
  for (const n of results.notAnalyzed) console.log(`Not analyzed: ${n}`);
  const SHOWN = 50;
  for (const i of results.issues.slice(0, SHOWN)) {
    const impact = i.impacts.map((x) => `${x.severity} ${x.quality.toLowerCase()}`).join(', ');
    console.log(`  [${impact}] ${i.rule}\n    ${i.file ?? '(project)'}${i.line ? `:${i.line}` : ''}  ${i.message}`);
  }
  if (results.issues.length > SHOWN) console.log(`  … and ${results.issues.length - SHOWN} more in results.json`);
  console.log(`\nOutput:\n  ${resultsPath}`);
  console.log(`  ${server.base}/dashboard?id=${encodeURIComponent(key)}   (while the server runs: scanboard tool sonarqube --open)\n`);
  log(`Done in ${fmt(elapsed())}`);
  return results.issues.length ? 1 : 0;
}

let code: number;
try {
  code = await main();
} catch (e) {
  const failure = e instanceof Failure ? e : new Failure((e as Error).message);
  log(`✖ ${failure.message} (after ${fmt(elapsed())})`);
  code = failure.code;
}
process.exit(code);
