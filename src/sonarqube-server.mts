/**
 * The SonarQube server the sonarqube check (sonarqube.mts) runs, and what scanboard asks of it. No side effects on
 * import: `scanboard tool sonarqube`, and later the run and doctor, share it. The plan and the measurements behind each
 * choice: docs/plans/sonarqube.md.
 *
 * One server for every repository on the machine: the container `scanboard-sonarqube` (SonarQube Community Build, its
 * embedded H2 database in the volume `scanboard-sonarqube-data`), on a Docker network of the same name, its port
 * published on 127.0.0.1 only, on a port Docker picks. The scanner (SonarScanner CLI, sonar-scanner.mts, in Node.js'
 * image: the JavaScript and TypeScript analysis runs on it) reaches it on that network; the analyzers and the Java it
 * downloads from it are kept in the volume `scanboard-sonarqube-cache`.
 *
 * The server is disposable: scanboard computes its own finding IDs and keeps its own history. H2 can't be upgraded
 * (not even by one monthly release: "Upgrade is not supported on embedded database"), so both images are pinned by
 * digest, and a server created from another image, or that asks for a database migration, is removed with its data
 * and created again.
 *
 * Its admin password is random, set at creation and kept as a label of the container (`docker inspect` shows it to
 * whoever can already `docker exec` into it); never in a file, never on a command line. Each scan has its own analysis
 * token, revoked at the end.
 */
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, posix, win32 } from 'node:path';
import { byCodeUnit } from './text.mjs';

// ---------- the images: pinned by digest (as Trivy's), moved by `pnpm pins` (scripts/pins.mts) with a scanboard release

/** SonarQube Community Build: its image is multi-arch (amd64, arm64). */
export const SONARQUBE_VERSION = '26.12.0.136340';
export const SONARQUBE_IMAGE = `sonarqube:${SONARQUBE_VERSION}-community@sha256:823d10b1fb7b1524c9abd339f13caefbe52a5d1e26f5b3d436099b0aa7e941dc`;
/** The architectures SonarQube's image exists for, by Docker's names. */
export type ScannerArch = 'amd64' | 'arm64';
/** SonarScanner CLI, and the SHA-256 of its zip for each architecture (its own image is amd64 only: sonar-scanner.mts). */
export const SONAR_SCANNER_VERSION = '8.5.0.16571';
export const SONAR_SCANNER_SHA256: Record<ScannerArch, string> = {
  amd64: '62a200079f5ed38682e59ce5fb507f75b7a3c8dd672cfaf647be15a2406422cd',
  arm64: '7f6e2d95375765edcf02f370185f5d5976da55b3f8f3ef594d46f207abefb9d8',
};
/** The image it runs in, multi-arch: Node.js, on Debian (the scanner's Java needs glibc, which Alpine doesn't have). */
export const SONAR_SCANNER_NODE_VERSION = '26.15.1';
export const SONAR_SCANNER_IMAGE = `node:${SONAR_SCANNER_NODE_VERSION}-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e`;

/** The container, and the Docker network the scanner reaches it on. */
export const SERVER = 'scanboard-sonarqube';
export const DATA_VOLUME = 'scanboard-sonarqube-data';
export const CACHE_VOLUME = 'scanboard-sonarqube-cache';
const LABEL_IMAGE = 'scanboard.image';
const LABEL_PASSWORD = 'scanboard.password';

/**
 * The server's settings: no telemetry, no update centre (it can only be turned off at start), and smaller heaps than
 * SonarQube's own (2.0 GiB in all instead of 3.8, measured: the same issues). Elasticsearch without memory-mapped
 * files, so it doesn't need vm.max_map_count raised on a Linux host.
 */
export const SERVER_ENV: Record<string, string> = {
  SONAR_TELEMETRY_ENABLE: 'false',
  SONAR_UPDATECENTER_ACTIVATE: 'false',
  SONAR_WEB_JAVAOPTS: '-Xmx512m',
  SONAR_CE_JAVAOPTS: '-Xmx768m',
  SONAR_SEARCH_JAVAOPTS: '-Xms384m -Xmx384m',
  SONAR_SEARCH_JAVAADDITIONALOPTS: '-Dnode.store.allow_mmap=false',
};

// ---------- the project of a repository, and what the scanner reads of it

/**
 * The repository's SonarQube project: its folder name and 6 hex digits of its full path (as --tmp's folder), so two
 * clones of `web` don't share a project. On Windows the path counts without its case, as the file system does, and
 * splits at either slash.
 */
export function projectKey(root: string, platform: NodeJS.Platform = process.platform): string {
  const hash = createHash('sha256')
    .update(platform === 'win32' ? root.toLowerCase() : root)
    .digest('hex')
    .slice(0, 6);
  const name =
    (platform === 'win32' ? win32 : posix)
      .basename(root)
      .replace(/[^\w.-]+/g, '-')
      .replace(/^[.-]+/, '') || 'project';
  return `${name}-${hash}`;
}

/**
 * Left out always: dependencies are never ours to judge. git ignores them already, but the scanner walks a folder before
 * asking git, and pnpm's links in node_modules (Windows junctions, broken inside the container) each cost a warning.
 */
export const ALWAYS_EXCLUDED = ['**/node_modules/**'];

/** Test files by name, wherever they are (as findings.mts's TEST_FILE): SonarQube applies its test rules to them. */
const TEST_FILE_GLOBS = ['**/*.test.*', '**/*.spec.*', '**/test_*.py', '**/*_test.py', '**/conftest.py'];

/** areas.tests (path prefixes, or exact file names) as SonarQube globs, plus the test files by name. */
export function testGlobs(tests: string[]): string[] {
  const own = tests.filter((p) => p !== './' && p !== '.').map((p) => (p.endsWith('/') ? `${p}**` : p));
  return [...new Set([...own, ...TEST_FILE_GLOBS])];
}

export interface ScanTarget {
  root: string;
  /** the scanner's folder on this machine (sonar-scanner.mts) */
  scanner: string;
  key: string;
  /** sonarqube.exclusions: tracked files that aren't ours to judge */
  exclusions: string[];
  /** areas.tests */
  tests: string[];
  /** the data folder's path in the project, when it's inside: left out even when git doesn't ignore it */
  dataInProject?: string;
  /** the folder holding the coverage report scanboard wrote (prepared by the scan): mounted beside the sources */
  coverageDir?: string;
}

/** Where scannerRunArgs mounts the coverage report's folder in the scanner's container. */
const COVERAGE_MOUNT = '/tmp/coverage';
/** The coverage report scanboard writes for the scanner (genericCoverageXml), in that folder. */
export const COVERAGE_FILE = 'coverage.xml';

/** Where the scanner is mounted in its container. */
const SCANNER_MOUNT = '/opt/sonar-scanner';
/** The image's own user's folder: a new volume mounted on it becomes that user's, so the scanner can write its cache. */
const SCANNER_HOME = '/home/node';

/**
 * `docker run` for the scanner: the repository mounted read-only, the analyzers' cache, the token by name only. The
 * locale is set because Java reads file names by it: without one, a name that isn't ASCII is a file it can't open.
 * Sources and tests are the whole repository, told apart by testGlobs; git's ignore rules apply (SCM stays on: without
 * it SonarQube reads git-ignored files, and `.git/` itself). Its working files stay inside the container.
 */
export function scannerRunArgs(t: ScanTarget): string[] {
  const data = t.dataInProject ? [`${t.dataInProject.replace(/\/$/, '')}/**`] : [];
  const excluded = [...ALWAYS_EXCLUDED, ...t.exclusions, ...data];
  const tests = testGlobs(t.tests);
  const prop = (k: string, v: string | string[]) => `-Dsonar.${k}=${Array.isArray(v) ? v.join(',') : v}`;
  return [
    'run',
    '--rm',
    '--network',
    SERVER,
    '--user',
    'node',
    '-e',
    'SONAR_TOKEN',
    '-e',
    `SONAR_USER_HOME=${SCANNER_HOME}`,
    '-e',
    'LC_ALL=C.UTF-8',
    '--mount',
    `type=bind,source=${t.root},target=/usr/src,readonly`,
    '--mount',
    `type=bind,source=${t.scanner},target=${SCANNER_MOUNT},readonly`,
    '--mount',
    `type=volume,source=${CACHE_VOLUME},target=${SCANNER_HOME}`,
    ...(t.coverageDir ? ['--mount', `type=bind,source=${t.coverageDir},target=${COVERAGE_MOUNT},readonly`] : []),
    '--workdir',
    '/usr/src',
    '--entrypoint',
    `${SCANNER_MOUNT}/bin/sonar-scanner`,
    SONAR_SCANNER_IMAGE,
    prop('host.url', `http://${SERVER}:9000`),
    prop('projectKey', t.key),
    prop('projectName', basename(t.root) || t.key),
    prop('sources', '.'),
    prop('tests', '.'),
    prop('test.inclusions', tests),
    prop('exclusions', [...excluded, ...tests]),
    prop('test.exclusions', excluded),
    prop('working.directory', '/tmp/scannerwork'),
    ...(t.coverageDir ? [prop('coverageReportPaths', `${COVERAGE_MOUNT}/${COVERAGE_FILE}`)] : []),
  ];
}

// ---------- coverage: the reports the project's tests wrote, as SonarQube's generic coverage

/** A coverage report as the scan read it (sonarqube.coverage): how much of the repository it covers, how current it is. */
export interface CoverageReport {
  /** as configured */
  path: string;
  /** what it was read as */
  format?: 'LCOV' | 'Cobertura';
  /** the files of the repository it has lines for */
  files?: number;
  /** of those, the ones changed since the report was written: their lines may no longer match it */
  changedSince?: number;
  /** why it wasn't imported */
  problem?: string;
}

/** One line of a file, as the tests ran it: how often, and its branches (conditions) if it has any. */
export interface LineCoverage {
  hits: number;
  branches?: number;
  coveredBranches?: number;
}

/** A file's lines, by number. */
export type FileCoverage = Map<number, LineCoverage>;

/** A report read: its files by the path it gives them (relative to where the tests ran, or absolute), and where to look. */
export interface ReadCoverage {
  format: 'LCOV' | 'Cobertura';
  files: Map<string, FileCoverage>;
  /** Cobertura's <source> folders: what its relative file names are relative to */
  sources: string[];
}

/** Two readings of one line (a report's two records, two reports, a class's methods and the class): the most of each. */
function addLine(file: FileCoverage, n: number, l: LineCoverage): void {
  if (!Number.isInteger(n) || n < 1) return;
  const was = file.get(n);
  if (!was) {
    file.set(n, { ...l });
    return;
  }
  was.hits = Math.max(was.hits, l.hits);
  if (l.branches) {
    was.branches = Math.max(was.branches ?? 0, l.branches);
    was.coveredBranches = Math.max(was.coveredBranches ?? 0, l.coveredBranches ?? 0);
  }
}

/** `files`' entry for `path`, made if it's new. */
function fileOf(files: Map<string, FileCoverage>, path: string): FileCoverage {
  let f = files.get(path);
  if (!f) files.set(path, (f = new Map()));
  return f;
}

/** Every line of `from` into `into`'s entry for `path` (addLine's rule where both have it). */
export function mergeCoverage(into: Map<string, FileCoverage>, path: string, from: FileCoverage): void {
  const f = fileOf(into, path);
  for (const [n, l] of from) addLine(f, n, l);
}

/**
 * LCOV (Vitest, Jest, c8, nyc, coverage.py's `coverage lcov`, coverlet, ReportGenerator): DA for the lines, BRDA for
 * the branches (`-` for a branch never reached).
 */
function readLcov(text: string): Map<string, FileCoverage> {
  const files = new Map<string, FileCoverage>();
  let file: FileCoverage | undefined;
  const branches = new Map<number, LineCoverage>();
  const close = () => {
    if (file) for (const [n, b] of branches) addLine(file, n, b);
    branches.clear();
    file = undefined;
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith('SF:')) {
      close();
      file = fileOf(files, line.slice(3).trim());
    } else if (line === 'end_of_record') close();
    else if (file && line.startsWith('DA:')) {
      const [n, hits] = line.slice(3).split(',');
      addLine(file, Number(n), { hits: Math.max(0, Number(hits) || 0) });
    } else if (file && line.startsWith('BRDA:')) {
      const [n, , , taken] = line.slice(5).split(',');
      const b = branches.get(Number(n)) ?? { hits: 0, branches: 0, coveredBranches: 0 };
      b.branches = (b.branches ?? 0) + 1;
      if (Number(taken) > 0) b.coveredBranches = (b.coveredBranches ?? 0) + 1;
      branches.set(Number(n), b);
    }
  }
  close();
  return files;
}

const XML_ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const unescapeXml = (s: string) =>
  s.replace(/&(#x[\da-f]+|#\d+|\w+);/gi, (m, e: string) => {
    if (e[0] !== '#') return XML_ENTITIES[e] ?? m;
    return String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? Number.parseInt(e.slice(2), 16) : Number(e.slice(1)));
  });
const escapeXml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

/** A tag's attributes. */
function attributes(tag: string): Record<string, string> {
  const a: Record<string, string> = {};
  for (const m of tag.matchAll(/([\w:-]+)="([^"]*)"/g)) a[m[1]] = unescapeXml(m[2]);
  return a;
}

/**
 * Cobertura XML (coverage.py's `coverage xml`, coverlet, PHPUnit's --coverage-cobertura): each <class>'s <line>s, a
 * branch's conditions in condition-coverage ("50% (1/2)"). A class's lines come twice (its methods', then its own) and a
 * file can have several classes: they merge.
 */
function readCobertura(text: string): ReadCoverage {
  const files = new Map<string, FileCoverage>();
  const sources = [...text.matchAll(/<source>([^<]*)<\/source>/g)].map((m) => unescapeXml(m[1].trim())).filter(Boolean);
  let file: FileCoverage | undefined;
  for (const m of text.matchAll(/<(class|line)\s([^>]*)>/g)) {
    const a = attributes(m[2]);
    if (m[1] === 'class') {
      file = a.filename ? fileOf(files, a.filename) : undefined;
      continue;
    }
    if (!file) continue;
    const l: LineCoverage = { hits: Math.max(0, Number(a.hits) || 0) };
    const conditions = /\((\d+)\/(\d+)\)/.exec(a['condition-coverage'] ?? '');
    if (a.branch?.toLowerCase() === 'true' && conditions && Number(conditions[2]) > 0) {
      l.branches = Number(conditions[2]);
      l.coveredBranches = Math.min(Number(conditions[1]), l.branches);
    }
    addLine(file, Number(a.number), l);
  }
  return { format: 'Cobertura', files, sources };
}

/** The report's format, by its start: Cobertura's <coverage line-rate=…>, or LCOV's records (TN:, SF:). */
export function readCoverage(text: string): ReadCoverage | undefined {
  const head = text.slice(0, 4096);
  const tag = head.indexOf('<coverage');
  if (tag >= 0) {
    const end = head.indexOf('>', tag);
    return head.slice(tag, end < 0 ? undefined : end).includes('line-rate=') ? readCobertura(text) : undefined;
  }
  if (!text.split(/\r?\n/, 50).some((l) => l.startsWith('SF:') || l.startsWith('TN:'))) return undefined;
  return { format: 'LCOV', files: readLcov(text), sources: [] };
}

/**
 * SonarQube's generic coverage (sonar.coverageReportPaths), which it imports for every language: the files by their
 * repository-relative path, which the scanner resolves against its base folder. A line past the file's end (a report
 * older than the file) would fail the whole analysis: `lineCount` leaves those out.
 */
export function genericCoverageXml(files: Map<string, FileCoverage>, lineCount: (path: string) => number = () => Infinity): string {
  const out = ['<coverage version="1">'];
  for (const path of [...files.keys()].sort(byCodeUnit)) {
    const last = lineCount(path);
    const lines = [...files.get(path)!].filter(([n]) => n <= last).sort((a, b) => a[0] - b[0]);
    if (!lines.length) continue;
    out.push(`  <file path="${escapeXml(path)}">`);
    for (const [n, l] of lines) {
      const covered = l.hits > 0 || (l.coveredBranches ?? 0) > 0;
      const branches = l.branches ? ` branchesToCover="${l.branches}" coveredBranches="${l.coveredBranches ?? 0}"` : '';
      out.push(`    <lineToCover lineNumber="${n}" covered="${covered}"${branches}/>`);
    }
    out.push('  </file>');
  }
  out.push('</coverage>');
  return `${out.join('\n')}\n`;
}

// ---------- C# and VB.NET: SonarScanner for .NET, on this machine

/**
 * SonarScanner for .NET, a dotnet tool installed at this version into the data folder: C# and VB.NET need a build, and
 * the build needs the project's own SDK (global.json) and NuGet feeds, which only this machine has. It runs `begin`,
 * the build of each dotnet project, then `end`; its Java comes from the SonarQube server (JRE provisioning, nothing
 * from the internet). With `scanAll` it analyzes the repository's other files too, so a repository with dotnet
 * projects has one analysis of everything, in place of the SonarScanner CLI's.
 */
export const SONAR_SCANNER_DOTNET_VERSION = '12.1.0';

/** The build's own output in the copy: each project's bin/ and obj/, which git ignores in the repository but the copy has no git. */
export function buildOutputGlobs(projectFiles: string[]): string[] {
  const dirs = [...new Set(projectFiles.map((f) => posix.dirname(f.replace(/\\/g, '/'))))].sort(byCodeUnit);
  return dirs.flatMap((d) => (d === '.' ? ['bin/**', 'obj/**'] : [`${d}/bin/**`, `${d}/obj/**`]));
}

export interface DotnetScanTarget {
  key: string;
  /** the repository's folder name, for the project's name */
  name: string;
  /** the server, as this machine reaches it */
  hostUrl: string;
  /** the copy of the repository that is built and analyzed */
  copy: string;
  /** sonarqube.exclusions, and the build output (buildOutputGlobs) */
  exclusions: string[];
  /** the coverage report scanboard wrote, on this machine; its paths are relative, so they resolve in the copy */
  coverage?: string;
}

/**
 * `dotnet-sonarscanner begin`. The token isn't here: it goes by the environment (SONARQUBE_SCANNER_PARAMS), never a
 * command line. No targets installed into the user's MSBuild folders (`/install:false`): the build imports them
 * itself (dotnetBuildArgs). The copy has no git, so blame is off and the copy holds only what git doesn't ignore; the
 * project's own Roslyn analyzers stay its build's business (their issues aren't imported: they repeat Sonar's rules).
 */
export function dotnetBeginArgs(t: DotnetScanTarget): string[] {
  const d = (k: string, v: string | string[]) => `/d:sonar.${k}=${Array.isArray(v) ? v.join(',') : v}`;
  return [
    'begin',
    `/k:${t.key}`,
    `/n:${t.name}`,
    '/install:false',
    d('host.url', t.hostUrl),
    d('projectBaseDir', t.copy),
    d('scanner.scanAll', 'true'),
    d('scm.disabled', 'true'),
    d('cs.roslyn.ignoreIssues', 'true'),
    d('vbnet.roslyn.ignoreIssues', 'true'),
    d('exclusions', [...ALWAYS_EXCLUDED, ...t.exclusions]),
    ...(t.coverage ? [d('coverageReportPaths', t.coverage)] : []),
  ];
}

/**
 * `dotnet build` of one project in the copy, with the analysis: SonarScanner for .NET's targets imported by
 * CustomBeforeMicrosoftCommonTargets, pointed at begin's working folder. A full build (an incremental one would skip
 * the compiler, and with it the analysis); only errors printed (each rule's warning would flood the log).
 */
export function dotnetBuildArgs(path: string, targets: string, sonarTemp: string): string[] {
  return [
    'build',
    path,
    '--no-incremental',
    '-nologo',
    '-v:q',
    '-clp:ErrorsOnly;Summary',
    `-p:CustomBeforeMicrosoftCommonTargets=${targets}`,
    `-p:SonarQubeTempPath=${sonarTemp}`,
  ];
}

// ---------- the container

export type Docker = (args: string[]) => SpawnSyncReturns<string>;
export const docker: Docker = (args) => spawnSync('docker', args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });

export interface ServerState {
  exists: boolean;
  running?: boolean;
  /** the image it was created from (its label): not SONARQUBE_IMAGE means recreate it */
  image?: string;
  password?: string;
}

export function serverState(run: Docker = docker): ServerState {
  const r = run(['container', 'inspect', SERVER, '--format', '{{json .State.Running}} {{json .Config.Labels}}']);
  if (r.status !== 0) return { exists: false };
  const [running, ...labels] = r.stdout.trim().split(' ');
  let parsed: Record<string, string> = {};
  try {
    parsed = (JSON.parse(labels.join(' ')) as Record<string, string> | null) ?? {};
  } catch {
    // no labels: not a container scanboard made, recreated below
  }
  return { exists: true, running: running === 'true', image: parsed[LABEL_IMAGE], password: parsed[LABEL_PASSWORD] };
}

/** A password SonarQube accepts: 12 characters or more, upper and lower case, a digit and a special character. */
export const newPassword = () => `${randomBytes(24).toString('base64url')}Aa1!`;

export type Created = { ok: true } | { ok: false; conflict: boolean; reason: string };

/**
 * Creates and starts the server with this admin password (still admin/admin inside until setPassword). The password
 * reaches Docker through a label file, never the command line. A name conflict means another scan created it first.
 */
export function createServer(password: string, run: Docker = docker): Created {
  if (run(['network', 'inspect', SERVER, '--format', '{{.Name}}']).status !== 0) {
    const n = run(['network', 'create', SERVER]);
    // created meanwhile by another scan: fine
    if (n.status !== 0 && !/already exists/i.test(n.stderr)) return { ok: false, conflict: false, reason: n.stderr.trim() };
  }
  const dir = mkdtempSync(join(tmpdir(), 'scanboard-sonarqube-'));
  const labels = join(dir, 'labels');
  try {
    writeFileSync(labels, `${LABEL_IMAGE}=${SONARQUBE_IMAGE}\n${LABEL_PASSWORD}=${password}\n`, { mode: 0o600 });
    const r = run([
      'run',
      '-d',
      '--name',
      SERVER,
      '--network',
      SERVER,
      '-p',
      '127.0.0.1::9000',
      '--mount',
      `type=volume,source=${DATA_VOLUME},target=/opt/sonarqube/data`,
      '--label-file',
      labels,
      ...Object.entries(SERVER_ENV).flatMap(([k, v]) => ['-e', `${k}=${v}`]),
      SONARQUBE_IMAGE,
    ]);
    if (r.status === 0) return { ok: true };
    return {
      ok: false,
      conflict: /already in use|Conflict/i.test(r.stderr),
      reason: r.stderr.trim() || `docker run exited with ${r.status}`,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Removes the server and its data: what a server from another image, or one asking for a migration, needs. */
export function removeServer(run: Docker = docker): void {
  run(['rm', '-f', SERVER]);
  run(['volume', 'rm', DATA_VOLUME]);
}

export const startServer = (run: Docker = docker) => run(['start', SERVER]);

/** Stops it, giving SonarQube time to close its database cleanly. */
export const stopServer = (run: Docker = docker) => run(['stop', '-t', '60', SERVER]);

/** The host port Docker published the server's 9000 on (on 127.0.0.1), or undefined. */
export function serverPort(run: Docker = docker): number | undefined {
  const r = run(['port', SERVER, '9000/tcp']);
  const m = r.status === 0 ? /:(\d+)\s*$/m.exec(r.stdout.split('\n')[0]) : null;
  return m ? Number(m[1]) : undefined;
}

/** Its last log lines, for a server that wouldn't start. */
export const serverLogs = (run: Docker = docker) => run(['logs', '--tail', '15', SERVER]).stdout?.trim() ?? '';

// ---------- its web API

export class SonarApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

type Params = Record<string, string | number | undefined>;

/** SonarQube's web API, as admin (Basic authentication) or a token. */
export class SonarApi {
  constructor(
    readonly base: string,
    private readonly user: string,
    private readonly password = '',
  ) {}

  async call<T>(method: 'GET' | 'POST', path: string, params: Params = {}): Promise<T> {
    const query = new URLSearchParams(
      Object.entries(params).flatMap(([k, v]) => (v === undefined ? [] : [[k, String(v)] as [string, string]])),
    ).toString();
    const url = `${this.base}/${path}${method === 'GET' && query ? `?${query}` : ''}`;
    const res = await fetch(url, {
      method,
      headers: {
        Authorization: `Basic ${Buffer.from(`${this.user}:${this.password}`).toString('base64')}`,
        ...(method === 'POST' ? { 'Content-Type': 'application/x-www-form-urlencoded' } : {}),
      },
      ...(method === 'POST' ? { body: query } : {}),
    });
    const text = await res.text();
    if (!res.ok) {
      let detail = text.slice(0, 300);
      try {
        detail = (JSON.parse(text) as { errors?: { msg: string }[] }).errors?.map((e) => e.msg).join('; ') || detail;
      } catch {
        // not JSON: the text as is
      }
      throw new SonarApiError(`${method} ${path}: HTTP ${res.status}${detail ? ` ${detail}` : ''}`, res.status);
    }
    return (text ? JSON.parse(text) : undefined) as T;
  }

  /** Whether these credentials log in. */
  async valid(): Promise<boolean> {
    try {
      return (await this.call<{ valid: boolean }>('GET', 'api/authentication/validate')).valid === true;
    } catch {
      return false;
    }
  }
}

/** The server's status (STARTING, UP, DB_MIGRATION_NEEDED, DOWN…), or undefined while it doesn't answer. */
export async function serverStatus(base: string): Promise<{ status: string; version?: string } | undefined> {
  try {
    const res = await fetch(`${base}/api/system/status`);
    return res.ok ? ((await res.json()) as { status: string; version?: string }) : undefined;
  } catch {
    return undefined;
  }
}

export const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

/** Short waits first (a server already up answers at once), then every 2 s. */
export const backoff = (attempt: number) => Math.min(250 * 2 ** attempt, 2000);

// ---------- what scanboard reads: the results.json the check writes

export interface SonarIssue {
  /** SonarQube's rule: typescript:S2871 */
  rule: string;
  /** its name, e.g. "Array.prototype.sort()" … should use a compare function */
  ruleName?: string;
  /** SonarQube's language key: ts, js, py, php, css, web, docker… */
  language?: string;
  /** relative to the repository; none for an issue on the project as a whole */
  file?: string;
  line?: number;
  endLine?: number;
  message: string;
  /** SonarQube's estimate of the time to fix it: "5min", "1h" */
  effort?: string;
  /** its impacts: on maintainability, reliability, security */
  impacts: { quality: 'MAINTAINABILITY' | 'RELIABILITY' | 'SECURITY'; severity: string }[];
  /** what identifies it across runs: the rule, the file and its code, hashed (code-key.mts); never the code itself */
  key: string;
}

export interface SonarMeasures {
  /** lines of code */
  ncloc?: number;
  functions?: number;
  complexity?: number;
  cognitiveComplexity?: number;
  /** % of lines in duplicated blocks */
  duplicatedLinesDensity?: number;
  duplicatedBlocks?: number;
  /** time to fix every maintainability issue, in minutes */
  technicalDebtMinutes?: number;
  /** technical debt over the time to write the code, % */
  debtRatio?: number;
  /** A (best) to E */
  ratings: { maintainability?: string; reliability?: string; security?: string };
  /** lines of code per SonarQube language key: { ts: 7393, css: 40 } */
  languages: Record<string, number>;
  /** % of the lines and conditions to cover that the tests ran: only from an imported report (else SonarQube says 0) */
  coverage?: number;
  linesToCover?: number;
  uncoveredLines?: number;
}

export interface SonarFileMeasure {
  file: string;
  value: number;
}

export interface SonarqubeResults {
  sonarqube: string;
  scanner: string;
  projectKey: string;
  /** when the server finished processing the analysis (ISO) */
  analyzedAt?: string;
  measures: SonarMeasures;
  /** the files with the highest cognitive complexity, and with the most duplicated lines (ten each, highest first) */
  mostComplex: SonarFileMeasure[];
  mostDuplicated: SonarFileMeasure[];
  issues: SonarIssue[];
  /** issues SonarQube has but its API doesn't hand out (it stops at 10,000) */
  notRead: number;
  /** what this scan couldn't analyze, and why: C# and VB.NET without the .NET SDK, a dotnet project that didn't build */
  notAnalyzed: string[];
  /** the coverage reports configured, read or not (absent in results from before 0.9) */
  coverageReports?: CoverageReport[];
}

/** The metrics measures() asks for: MQR mode's where it has its own (the ratings and the debt), the classic ones as fallback. */
export const METRICS = [
  'ncloc',
  'functions',
  'complexity',
  'cognitive_complexity',
  'duplicated_lines_density',
  'duplicated_blocks',
  'software_quality_maintainability_remediation_effort',
  'sqale_index',
  'software_quality_maintainability_debt_ratio',
  'sqale_debt_ratio',
  'software_quality_maintainability_rating',
  'software_quality_reliability_rating',
  'software_quality_security_rating',
  'ncloc_language_distribution',
  'coverage',
  'lines_to_cover',
  'uncovered_lines',
];

const RATING = ['A', 'B', 'C', 'D', 'E'];
/** "1.0" is A … "5.0" is E. */
export const ratingLetter = (v: string | undefined) => (v === undefined ? undefined : RATING[Math.round(Number(v)) - 1]);

/** api/measures/component's measures, read. */
export function readMeasures(measures: { metric: string; value?: string }[]): SonarMeasures {
  const m = new Map(measures.filter((x) => x.value !== undefined).map((x) => [x.metric, x.value!]));
  const num = (...keys: string[]) => {
    for (const k of keys) if (m.has(k) && Number.isFinite(Number(m.get(k)))) return Number(m.get(k));
    return undefined;
  };
  const languages: Record<string, number> = {};
  for (const part of (m.get('ncloc_language_distribution') ?? '').split(';')) {
    const [lang, n] = part.split('=');
    if (lang && Number.isFinite(Number(n))) languages[lang] = Number(n);
  }
  return {
    ncloc: num('ncloc'),
    functions: num('functions'),
    complexity: num('complexity'),
    cognitiveComplexity: num('cognitive_complexity'),
    duplicatedLinesDensity: num('duplicated_lines_density'),
    duplicatedBlocks: num('duplicated_blocks'),
    technicalDebtMinutes: num('software_quality_maintainability_remediation_effort', 'sqale_index'),
    debtRatio: num('software_quality_maintainability_debt_ratio', 'sqale_debt_ratio'),
    ratings: {
      maintainability: ratingLetter(m.get('software_quality_maintainability_rating')),
      reliability: ratingLetter(m.get('software_quality_reliability_rating')),
      security: ratingLetter(m.get('software_quality_security_rating')),
    },
    languages,
    coverage: num('coverage'),
    linesToCover: num('lines_to_cover'),
    uncoveredLines: num('uncovered_lines'),
  };
}

/**
 * The coverage measure in words, for the reports and the console: the percentage and the reports it comes from, with
 * what makes it doubtful (a report older than files it covers); or why there is none. Undefined for results that
 * predate coverage.
 */
export function coverageText(m: SonarMeasures, reports: CoverageReport[] | undefined): string | undefined {
  if (!reports) return undefined;
  if (!reports.length) return 'not imported ("sonarqube.coverage" is empty)';
  const n = (x: number) => x.toLocaleString('en-GB');
  const read = reports.filter((r) => !r.problem);
  const problems = reports.filter((r) => r.problem).map((r) => `${r.path}: ${r.problem}`);
  if (!read.length) return `not imported (${problems.join('; ')})`;
  if (m.coverage === undefined) return `not measured: SonarQube analyzed none of the files in ${read.map((r) => r.path).join(', ')}`;
  const lines =
    m.linesToCover !== undefined && m.uncoveredLines !== undefined
      ? `, ${n(m.linesToCover - m.uncoveredLines)} of ${n(m.linesToCover)} lines`
      : '';
  const stale = read
    .filter((r) => r.changedSince)
    .map((r) => `${r.path} is older than ${r.changedSince} of its ${r.files} files: run the tests again`);
  return `${m.coverage}%${lines} (from ${read.map((r) => r.path).join(', ')})${[...stale, ...problems].map((x) => `; ${x}`).join('')}`;
}

/** One issue as api/issues/search gives it (the fields read here). */
export interface RawIssue {
  rule: string;
  component: string;
  line?: number;
  textRange?: { startLine: number; endLine: number };
  message: string;
  effort?: string;
  impacts?: { softwareQuality: string; severity: string }[];
}
export interface RawRule {
  key: string;
  name?: string;
  lang?: string;
}

const QUALITIES = ['MAINTAINABILITY', 'RELIABILITY', 'SECURITY'] as const;

/** api/issues/search's issues, read: paths relative to the repository, the code hashed (keyOf, code-key.mts). */
export function readIssues(
  issues: RawIssue[],
  rules: RawRule[],
  key: string,
  keyOf: (rule: string, path: string, start: number, end: number) => string,
): SonarIssue[] {
  const byKey = new Map(rules.map((r) => [r.key, r]));
  return issues.map((i) => {
    const file = i.component.startsWith(`${key}:`) ? i.component.slice(key.length + 1) : undefined;
    const line = i.textRange?.startLine ?? i.line;
    const endLine = i.textRange?.endLine ?? line;
    const rule = byKey.get(i.rule);
    return {
      rule: i.rule,
      ruleName: rule?.name,
      language: rule?.lang,
      file,
      line,
      endLine,
      message: i.message,
      effort: i.effort,
      impacts: (i.impacts ?? [])
        .filter((x): x is { softwareQuality: (typeof QUALITIES)[number]; severity: string } =>
          (QUALITIES as readonly string[]).includes(x.softwareQuality),
        )
        .map((x) => ({ quality: x.softwareQuality, severity: x.severity })),
      // an issue on a whole file or the project: keyed by where it is, there's no code to point at
      key: keyOf(i.rule, file ?? '', line ?? 0, endLine ?? 0),
    };
  });
}
