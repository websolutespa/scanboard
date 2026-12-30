/**
 * `scanboard tool sonarqube` (src/sonarqube.mts) and the server it runs (src/sonarqube-server.mts), in a temporary
 * repository with Docker faked (test/harness.mts) and SonarQube's web API faked behind fetch, answering from responses
 * recorded from SonarQube 26.12 (test/samples/sonarqube-*.json): the server created, started, recreated or left alone,
 * its password never on a command line, the scanner's arguments and token, the results written, what's printed, the
 * server stopped or not at the end, and the exit codes.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { codeKeys } from '../src/code-key.mjs';
import {
  backoff,
  buildOutputGlobs,
  coverageText,
  CACHE_VOLUME,
  DATA_VOLUME,
  dotnetBeginArgs,
  dotnetBuildArgs,
  genericCoverageXml,
  projectKey,
  ratingLetter,
  readIssues,
  readMeasures,
  readCoverage,
  scannerRunArgs,
  serverPort,
  serverState,
  SERVER,
  SERVER_ENV,
  SonarApi,
  SONAR_SCANNER_DOTNET_VERSION,
  SONAR_SCANNER_IMAGE,
  SONAR_SCANNER_VERSION,
  SONARQUBE_IMAGE,
  SONARQUBE_VERSION,
  testGlobs,
  type Docker,
  type RawIssue,
  type SonarqubeResults,
} from '../src/sonarqube-server.mjs';
import { calls, fakeTools, runScript, tempRepo, tool, type Call, type Handler, type Reply } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

afterEach(() => {
  vi.unstubAllGlobals();
});

const sample = (name: string) => JSON.parse(readFileSync(join(import.meta.dirname, 'samples', name), 'utf8'));
const ISSUES = sample('sonarqube-issues.json') as { issues: RawIssue[]; rules: { key: string; name: string; lang: string }[] };
const MEASURES = sample('sonarqube-measures.json');
const TREE = sample('sonarqube-component-tree.json');
const PORT = 59999;
const BASE = `http://127.0.0.1:${PORT}`;
/** the project the samples come from: their issues' components are `<it>:<file>` */
const SAMPLE_KEY = 'scanboard-53ecb3';

// ---------- a fake SonarQube, behind fetch

interface FakeSonar {
  /** what api/system/status answers, in turn (the last one from then on); undefined: not answering */
  statuses: (string | undefined)[];
  /** the admin password the server accepts */
  password: string;
  /** the last processed analysis task; each scan adds one */
  task?: { id: string; status: string; errorMessage?: string };
  tasks: number;
  /** the status of the task the next scan makes */
  nextStatus: string;
  /** how many times api/ce/component still shows the new task queued */
  queued: number;
  /** api/user_tokens/revoke fails */
  revokeFails?: boolean;
  issues: RawIssue[];
  /** the total the issues API reports (default: the issues' count) */
  total?: number;
  projectExists: boolean;
  tokens: string[];
  revoked: string[];
  /** every request: method and path */
  requests: string[];
  /** measures api/measures/component answers besides the sample's (coverage) */
  measures?: { metric: string; value: string }[];
}

function fakeSonar(o: Partial<FakeSonar> = {}): FakeSonar {
  return {
    statuses: ['UP'],
    password: 'admin',
    tasks: 0,
    nextStatus: 'SUCCESS',
    queued: 0,
    issues: [],
    projectExists: true,
    tokens: [],
    revoked: [],
    requests: [],
    ...o,
  };
}

/** The issues of the samples, for a project with this key (the samples' are another project's). */
const issuesFor = (key: string): RawIssue[] => ISSUES.issues.map((i) => ({ ...i, component: i.component.replace(SAMPLE_KEY, key) }));

function stubFetch(s: FakeSonar) {
  const json = (v: unknown, status = 200) => new Response(v === undefined ? null : JSON.stringify(v), { status });
  vi.stubGlobal('fetch', async (input: string, init: RequestInit = {}) => {
    const url = new URL(input);
    expect(url.origin).toBe(BASE);
    const method = init.method ?? 'GET';
    const path = url.pathname.slice(1);
    s.requests.push(`${method} ${path}`);
    const params = method === 'POST' ? new URLSearchParams(String(init.body ?? '')) : url.searchParams;
    if (path === 'api/system/status') {
      const status = s.statuses.length > 1 ? s.statuses.shift() : s.statuses[0];
      if (status === undefined) throw new TypeError('fetch failed');
      return json({ status, version: '26.12.0.136340' });
    }
    const auth = Buffer.from(String((init.headers as Record<string, string>).Authorization).replace(/^Basic /, ''), 'base64').toString();
    const authorized = auth === `admin:${s.password}`;
    if (path === 'api/authentication/validate') return json({ valid: authorized });
    if (!authorized) return json({ errors: [{ msg: 'Unauthorized' }] }, 401);
    switch (path) {
      case 'api/users/change_password':
        expect(params.get('previousPassword')).toBe(s.password);
        s.password = params.get('password')!;
        return json(undefined, 204);
      case 'api/user_tokens/generate': {
        expect(params.get('type')).toBe('GLOBAL_ANALYSIS_TOKEN');
        s.tokens.push(params.get('name')!);
        return json({ name: params.get('name'), token: `squ_fake_${s.tokens.length}` });
      }
      case 'api/user_tokens/revoke':
        if (s.revokeFails) return json({ errors: [{ msg: 'Insufficient privileges' }] }, 403);
        s.revoked.push(params.get('name')!);
        return json(undefined, 204);
      case 'api/ce/component':
        if (!s.task) return json({ errors: [{ msg: `Component key '${params.get('component')}' not found` }] }, 404);
        if (s.queued > 0)
          return (s.queued--, json({ queue: [{ id: 'queued', status: 'IN_PROGRESS' }], current: { id: 'older', status: 'SUCCESS' } }));
        return json({ queue: [], current: { ...s.task, executedAt: '2026-12-09T18:32:07+0000', executionTimeMs: 2750 } });
      case 'api/components/show':
        return s.projectExists ? json({ component: { key: params.get('component') } }) : json({ errors: [{ msg: 'not found' }] }, 404);
      case 'api/issues/search': {
        expect(params.get('impactSoftwareQualities')).toBe('MAINTAINABILITY,RELIABILITY,SECURITY');
        expect(params.get('issueStatuses')).toBe('OPEN,CONFIRMED');
        const ps = Number(params.get('ps'));
        const p = Number(params.get('p'));
        const page = s.issues.slice((p - 1) * ps, p * ps);
        return json({ paging: { pageIndex: p, pageSize: ps, total: s.total ?? s.issues.length }, issues: page, rules: ISSUES.rules });
      }
      case 'api/measures/component':
        return json({ component: { ...MEASURES.component, measures: [...MEASURES.component.measures, ...(s.measures ?? [])] } });
      case 'api/measures/component_tree':
        // the duplicated-lines tree: no file has any
        return json(params.get('metricKeys') === 'cognitive_complexity' ? TREE : { components: [] });
    }
    return json({ errors: [{ msg: `unexpected ${method} ${path}` }] }, 400);
  });
}

// ---------- a fake Docker, holding the server's container

interface FakeDocker {
  container?: { running: boolean; labels: Record<string, string> };
  images: Set<string>;
  network: boolean;
  /** the architecture of the images: Docker's */
  arch?: string;
  /** the docker run answering for the scanner */
  scanner?: Reply;
  /** answers instead of the usual success */
  create?: Reply;
  start?: Reply;
  /** what the server does when the container (re)starts: the statuses it answers then */
  onStart?: () => void;
}

const labelsOf = (call: Call) => {
  const file = call.args[call.args.indexOf('--label-file') + 1];
  return Object.fromEntries(
    readFileSync(file, 'utf8')
      .trim()
      .split('\n')
      .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
  );
};

function fakeDocker(d: FakeDocker, s: FakeSonar): Handler[] {
  return [
    tool('docker', { stdout: '29.10.1' }, (a) => a[0] === 'version'),
    tool(
      'docker',
      () =>
        d.container
          ? { stdout: `${d.container.running} ${JSON.stringify(d.container.labels)}\n` }
          : { status: 1, stderr: `Error: No such container: ${SERVER}` },
      (a) => a[0] === 'container' && a[1] === 'inspect',
    ),
    tool(
      'docker',
      (c) =>
        d.images.has(c.args[2]) ? { stdout: c.args[4] === '{{.Architecture}}' ? `${d.arch ?? 'arm64'}\n` : 'sha256:x' } : { status: 1 },
      (a) => a[0] === 'image' && a[1] === 'inspect',
    ),
    tool(
      'docker',
      (c) => ({ effect: () => d.images.add(c.args[2]) }),
      (a) => a[0] === 'pull',
    ),
    tool(
      'docker',
      () => (d.network ? { stdout: SERVER } : { status: 1 }),
      (a) => a[0] === 'network' && a[1] === 'inspect',
    ),
    tool('docker', { effect: () => (d.network = true) }, (a) => a[0] === 'network' && a[1] === 'create'),
    tool(
      'docker',
      (c) =>
        d.create ?? {
          stdout: 'abc123\n',
          effect: () => {
            d.container = { running: true, labels: labelsOf(c) };
            s.password = 'admin';
            s.task = undefined; // a new database
            d.onStart?.();
          },
        },
      (a) => a[0] === 'run' && a[1] === '-d',
    ),
    tool(
      'docker',
      () => d.start ?? { effect: () => ((d.container!.running = true), d.onStart?.()) },
      (a) => a[0] === 'start',
    ),
    tool('docker', { effect: () => d.container && (d.container.running = false) }, (a) => a[0] === 'stop'),
    tool('docker', { effect: () => (d.container = undefined) }, (a) => a[0] === 'rm'),
    tool('docker', {}, (a) => a[0] === 'volume' && a[1] === 'rm'),
    tool('docker', { stdout: `127.0.0.1:${PORT}\n` }, (a) => a[0] === 'port'),
    tool('docker', { stdout: 'ERROR es: bootstrap checks failed\n' }, (a) => a[0] === 'logs'),
    tool(
      'docker',
      () =>
        d.scanner ?? {
          stdout: 'INFO  EXECUTION SUCCESS\n',
          effect: () => (s.task = { id: `task-${++s.tasks}`, status: s.nextStatus }),
        },
      (a) => a[0] === 'run' && a[1] === '--rm',
    ),
  ];
}

// ---------- a fake .NET SDK and SonarScanner for .NET

interface FakeDotnet {
  /** dotnet --version answers */
  sdk: boolean;
  /** answers instead of installing the tool (which writes its executable and targets file) */
  install?: Reply;
  begin?: Reply;
  end?: Reply;
  /** the build of a project, by its path's last part; default success */
  build?: (project: string) => Reply | undefined;
  /** what the copy held at each build: its files, relative, with forward slashes */
  copies: string[][];
}

const listFiles = (dir: string): string[] =>
  (readdirSync(dir, { recursive: true, withFileTypes: true }) as import('node:fs').Dirent[])
    .filter((e) => e.isFile())
    .map((e) =>
      join(e.parentPath, e.name)
        .slice(dir.length + 1)
        .replace(/\\/g, '/'),
    )
    .sort();

function fakeDotnet(f: FakeDotnet, s: FakeSonar): Handler[] {
  const exe = process.platform === 'win32' ? 'dotnet-sonarscanner.exe' : 'dotnet-sonarscanner';
  const v = SONAR_SCANNER_DOTNET_VERSION;
  return [
    tool(
      'dotnet',
      () => (f.sdk ? { stdout: '10.0.405\n' } : undefined),
      (a) => a[0] === '--version',
    ),
    tool(
      'dotnet',
      (c) =>
        f.install ?? {
          effect: () => {
            const dir = c.args[c.args.indexOf('--tool-path') + 1];
            mkdirSync(dir, { recursive: true });
            writeFileSync(join(dir, exe), '');
            const targets = join(
              dir,
              '.store',
              'dotnet-sonarscanner',
              v,
              'dotnet-sonarscanner',
              v,
              'tools',
              'netcoreapp3.1',
              'any',
              'Targets',
            );
            mkdirSync(targets, { recursive: true });
            writeFileSync(join(targets, 'SonarQube.Integration.targets'), '<Project />');
          },
        },
      (a) => a[0] === 'tool' && a[1] === 'install',
    ),
    tool(
      'dotnet',
      (c) =>
        f.build?.(c.args[1].split(/[\\/]/).pop()!) ?? {
          effect: () => f.copies.push(listFiles(join(c.cwd!, '..', 'src'))),
        },
      (a) => a[0] === 'build',
    ),
    tool(
      'dotnet-sonarscanner',
      () => f.begin ?? {},
      (a) => a[0] === 'begin',
    ),
    tool(
      'dotnet-sonarscanner',
      () => f.end ?? { effect: () => (s.task = { id: `task-${++s.tasks}`, status: s.nextStatus }) },
      (a) => a[0] === 'end',
    ),
  ];
}

/** A server as scanboard leaves it: from the pinned image, with its password. */
const ours = (running: boolean, password = 'pw-from-label-1A!') => ({
  running,
  labels: { 'scanboard.image': SONARQUBE_IMAGE, 'scanboard.password': password },
});

function setup(
  o: { docker?: Partial<FakeDocker>; sonar?: Partial<FakeSonar>; files?: Record<string, string>; dotnet?: Partial<FakeDotnet> } = {},
) {
  const repo = tempRepo({ '.gitignore': '/.scanboard/\n', 'package.json': '{}', 'src/a.ts': 'export const a = 1;\n', ...o.files });
  const key = projectKey(repo);
  const s = fakeSonar({ issues: issuesFor(key), ...o.sonar });
  // the scanner downloaded by an earlier scan (its download: sonar-scanner.test.ts)
  const scanner = join(repo, '.scanboard', 'sonarqube', `scanner-cli-${SONAR_SCANNER_VERSION}-arm64`);
  mkdirSync(join(scanner, 'bin'), { recursive: true });
  writeFileSync(join(scanner, 'bin', 'sonar-scanner'), '');
  const d: FakeDocker = { images: new Set([SONARQUBE_IMAGE, SONAR_SCANNER_IMAGE]), network: true, ...o.docker };
  if (d.container?.labels['scanboard.password'] && !o.sonar?.password) s.password = d.container.labels['scanboard.password'];
  stubFetch(s);
  const n: FakeDotnet = { sdk: false, copies: [], ...o.dotnet };
  fakeTools(...fakeDotnet(n, s), ...fakeDocker(d, s));
  const run = (argv: string[] = []) => runScript('sonarqube', { cwd: repo, argv, env: { SCANBOARD_DATA_DIR: undefined } });
  const results = join(repo, '.scanboard', 'sonarqube', 'results.json');
  const dockerCalls = () => calls().filter((c) => c.cmd === 'docker');
  const did = (...prefix: string[]) => dockerCalls().some((c) => prefix.every((p, i) => c.args[i] === p));
  return { repo, scanner, key, s, d, n, run, results, dockerCalls, did };
}

const scannerCall = () => calls().find((c) => c.cmd === 'docker' && c.args[0] === 'run' && c.args[1] === '--rm')!;

describe('scanboard tool sonarqube: a scan', () => {
  it('the first one: images pulled, the server created with its password in a label file, the results read; exit 1, server stopped', async () => {
    const t = setup({ docker: { images: new Set(), network: false }, sonar: { statuses: [undefined, 'STARTING', 'UP'] } });
    let labels: Record<string, string> = {};
    t.d.onStart = () => (labels = t.d.container!.labels);
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);

    // both images pulled once, by digest
    expect(
      t
        .dockerCalls()
        .filter((c) => c.args[0] === 'pull')
        .map((c) => c.args),
    ).toEqual([
      ['pull', '--quiet', SONARQUBE_IMAGE],
      ['pull', '--quiet', SONAR_SCANNER_IMAGE],
    ]);
    expect(t.did('network', 'create', SERVER)).toBe(true);
    const create = t.dockerCalls().find((c) => c.args[0] === 'run' && c.args[1] === '-d')!;
    expect(create.args).toEqual([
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
      expect.any(String),
      ...Object.entries(SERVER_ENV).flatMap(([k, v]) => ['-e', `${k}=${v}`]),
      SONARQUBE_IMAGE,
    ]);
    // the password: random, in the label file only (deleted once the container has it), then set as admin's
    const password = labels['scanboard.password'];
    expect(password).toMatch(/^[\w-]{32}Aa1!$/);
    expect(labels['scanboard.image']).toBe(SONARQUBE_IMAGE);
    expect(existsSync(create.args[create.args.indexOf('--label-file') + 1])).toBe(false);
    expect(calls().some((c) => c.args.some((a) => a.includes(password)))).toBe(false);
    expect(t.s.password).toBe(password);
    expect(r.out).not.toContain(password);

    // the scanner: the repository read-only, the token by name only, revoked at the end
    const scan = scannerCall();
    expect(scan.args.slice(0, scan.args.indexOf(SONAR_SCANNER_IMAGE) + 1)).toEqual([
      'run',
      '--rm',
      '--network',
      SERVER,
      '--user',
      'node',
      '-e',
      'SONAR_TOKEN',
      '-e',
      'SONAR_USER_HOME=/home/node',
      '-e',
      'LC_ALL=C.UTF-8',
      '--mount',
      `type=bind,source=${t.repo},target=/usr/src,readonly`,
      '--mount',
      `type=bind,source=${t.scanner},target=/opt/sonar-scanner,readonly`,
      '--mount',
      `type=volume,source=${CACHE_VOLUME},target=/home/node`,
      '--workdir',
      '/usr/src',
      '--entrypoint',
      '/opt/sonar-scanner/bin/sonar-scanner',
      SONAR_SCANNER_IMAGE,
    ]);
    expect(scan.args).toContain(`-Dsonar.projectKey=${t.key}`);
    expect(scan.env?.SONAR_TOKEN).toBe('squ_fake_1');
    expect(scan.args.join(' ')).not.toContain('squ_fake_1');
    expect(r.out).not.toContain('squ_fake_1');
    expect(t.s.revoked).toEqual(t.s.tokens);
    expect(t.s.tokens[0]).toMatch(new RegExp(`^scanboard-${t.key}-\\d+$`));

    // the results: the sample's issues and measures, a hash in place of the code
    const results = JSON.parse(readFileSync(t.results, 'utf8'));
    expect(results).toMatchObject({
      sonarqube: '26.12.0.136340',
      scanner: SONAR_SCANNER_VERSION,
      projectKey: t.key,
      analyzedAt: '2026-12-09T18:32:07+0000',
      notRead: 0,
      notAnalyzed: [],
      measures: {
        ncloc: 8201,
        functions: 872,
        cognitiveComplexity: 3035,
        duplicatedLinesDensity: 0,
        technicalDebtMinutes: 2,
        ratings: { maintainability: 'A', reliability: 'D' },
        languages: { docker: 19, ts: 8116, web: 66 },
      },
      mostComplex: [
        { file: 'src/findings.mts', value: 526 },
        { file: 'src/eol.mts', value: 411 },
        { file: 'src/run.mts', value: 332 },
      ],
      mostDuplicated: [],
    });
    expect(results.issues).toHaveLength(4);
    expect(results.issues[2]).toEqual({
      rule: 'typescript:S2871',
      ruleName: '"Array.prototype.sort()" and "Array.prototype.toSorted()" should use a compare function',
      language: 'ts',
      file: 'src/config.mts',
      line: 401,
      endLine: 401,
      message: 'Provide a compare function that depends on "String.localeCompare", to reliably sort elements alphabetically.',
      effort: '10min',
      impacts: [{ quality: 'RELIABILITY', severity: 'HIGH' }],
      key: expect.stringMatching(/^[0-9a-f]{16}$/),
    });

    expect(r.out).toMatch(/4 issue\(s\) in 8201 lines of code \(ts 8116, web 66, docker 19\)/);
    expect(r.out).toMatch(
      /Maintainability A · reliability D · security — · duplication 0% · cognitive complexity 3035 · technical debt 2 min/,
    );
    expect(r.out).toMatch(/\[HIGH reliability\] typescript:S2871\n {4}src\/config\.mts:401 {2}Provide a compare function/);
    expect(r.out).toContain(`created the server (SonarQube ${SONARQUBE_VERSION})`);
    expect(r.out).toMatch(
      /▶ \[1\/4\] SonarQube server[\s\S]*▶ \[2\/4\] Scan[\s\S]*▶ \[3\/4\] Server processing[\s\S]*processed in 2\.8s[\s\S]*▶ \[4\/4\] Read results/,
    );
    // started by this scan: stopped when it ends
    expect(r.out).toMatch(/Stopping the SonarQube server \(this scan started it/);
    expect(t.d.container!.running).toBe(false);
    expect(t.dockerCalls().at(-1)!.args).toEqual(['stop', '-t', '60', SERVER]);
  });

  it('a running server is used as it is, and left running; a clean project: exit 0', async () => {
    const t = setup({ docker: { container: ours(true) }, sonar: { issues: [], task: { id: 'old', status: 'SUCCESS' } } });
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(0);
    expect(t.did('run', '-d')).toBe(false);
    expect(t.did('start')).toBe(false);
    expect(t.did('stop')).toBe(false);
    expect(t.did('pull')).toBe(false);
    expect(r.out).toMatch(/the server is running/);
    expect(r.out).toMatch(/\n0 issue\(s\) in 8201 lines of code/);
    expect(JSON.parse(readFileSync(t.results, 'utf8')).issues).toEqual([]);
  });

  it('a stopped server is started, then stopped; kept running with --keep-server or "keepServer": true', async () => {
    let t = setup({ docker: { container: ours(false) } });
    let r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(r.out).toMatch(/started the server \(it was stopped\)/);
    expect(t.did('start', SERVER)).toBe(true);
    expect(t.did('stop')).toBe(true);

    t = setup({ docker: { container: ours(false) } });
    r = await t.run(['--keep-server']);
    expect(t.did('start', SERVER)).toBe(true);
    expect(t.did('stop')).toBe(false);
    expect(r.out).not.toMatch(/Stopping/);

    t = setup({ docker: { container: ours(false) }, files: { 'scanboard.json': JSON.stringify({ sonarqube: { keepServer: true } }) } });
    await t.run();
    expect(t.did('stop')).toBe(false);
  });

  it("a server from another image, or not scanboard's, is removed with its data and created again", async () => {
    const labelSets: Record<string, string>[] = [
      { 'scanboard.image': 'sonarqube:26.11.0.134175-community@sha256:old', 'scanboard.password': 'x' },
      {},
    ];
    for (const labels of labelSets) {
      const t = setup({ docker: { container: { running: true, labels } } });
      const r = await t.run();
      expect(r.code, r.out + r.err).toBe(1);
      const order = t.dockerCalls().map((c) => c.args.slice(0, 2).join(' '));
      expect(order.indexOf('rm -f')).toBeLessThan(order.indexOf('volume rm'));
      expect(order.indexOf('volume rm')).toBeLessThan(order.indexOf('run -d'));
      expect(t.did('volume', 'rm', DATA_VOLUME)).toBe(true);
      expect(r.out).toMatch(/removing the server and its data, to create it again/);
      expect(r.out).toMatch(
        labels['scanboard.image'] ? /the server runs sonarqube:26\.11\.0\.134175-community,/ : /an image scanboard did not label/,
      );
    }
  });

  it('a database from another version is replaced once; a second time, the scan fails (exit 3)', async () => {
    let t = setup({ docker: { container: ours(false) }, sonar: { statuses: ['DB_MIGRATION_NEEDED'] } });
    t.d.onStart = () => (t.s.statuses = ['UP']);
    t.d.onStart = (() => {
      let starts = 0;
      // the restart of the old server asks for a migration; the new one is fine
      return () => (t.s.statuses = [++starts === 1 ? 'DB_MIGRATION_NEEDED' : 'UP']);
    })();
    let r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(r.out).toMatch(/its database is from another SonarQube version \(the embedded one cannot be upgraded\): removing/);
    expect(t.did('volume', 'rm', DATA_VOLUME)).toBe(true);

    t = setup({ docker: { container: ours(true) }, sonar: { statuses: ['DB_MIGRATION_NEEDED'] } });
    t.d.onStart = () => (t.s.statuses = ['DB_MIGRATION_NEEDED']);
    r = await t.run();
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.out).toMatch(/✖ the SonarQube server is DB_MIGRATION_NEEDED\. Its last log lines:\nERROR es: bootstrap checks failed/);
    expect(existsSync(t.results)).toBe(false);
  });

  it("a password that doesn't log in: admin/admin gets it set; otherwise the server is recreated, and a second failure is exit 3", async () => {
    // a scan that stopped between creating the server and setting its password
    let t = setup({ docker: { container: ours(true, 'set-later-1A!') }, sonar: { password: 'admin' } });
    let r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(t.s.password).toBe('set-later-1A!');
    expect(t.did('run', '-d')).toBe(false);

    // someone changed it: recreated, its new password set
    t = setup({ docker: { container: ours(true, 'label-1A!') }, sonar: { password: 'changed-by-hand' } });
    r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(r.out).toMatch(/its admin password isn't the one scanboard set: removing/);
    expect(t.did('run', '-d')).toBe(true);

    // and when even the new server won't take it
    t = setup({ docker: { container: ours(true, 'label-1A!') }, sonar: { password: 'changed-by-hand' } });
    t.d.onStart = () => (t.s.password = 'something-else');
    r = await t.run();
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.out).toMatch(/✖ can't log in to the SonarQube server, even after creating it again/);
  });

  it('a server that stops while starting, or never answers: exit 3 with its last log lines', async () => {
    const t = setup({ docker: { container: ours(false) }, sonar: { statuses: [undefined] } });
    t.d.onStart = () => (t.d.container!.running = false); // it exits at once
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.out).toMatch(/✖ the SonarQube server is EXITED\. Its last log lines:\nERROR es: bootstrap checks failed/);
  });

  it('another scan creating the server at the same time: this one waits for it, and leaves it to that scan to stop', async () => {
    const t = setup({
      docker: {
        create: { status: 125, stderr: `docker: Error response from daemon: Conflict. The container name "/${SERVER}" is already in use.` },
      },
    });
    // the other scan's server, created meanwhile
    t.d.create = {
      status: 125,
      stderr: `Conflict. The container name "/${SERVER}" is already in use`,
      effect: () => {
        t.d.container = ours(true, 'other-1A!');
        t.s.password = 'other-1A!';
      },
    };
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(r.out).toMatch(/another scan is creating the server: waiting for it/);
    expect(t.did('stop')).toBe(false);
  });

  it("a server that can't be created, or started: exit 3", async () => {
    let t = setup({ docker: { create: { status: 125, stderr: 'no space left on device' } } });
    let r = await t.run();
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.out).toMatch(/✖ couldn't create the SonarQube server: no space left on device/);

    t = setup({ docker: { container: ours(false), start: { status: 1, stderr: 'port is already allocated' } } });
    r = await t.run();
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.out).toMatch(/✖ couldn't start the SonarQube server: port is already allocated/);
  });

  it("no scanner for Docker's architecture, or its download failing: exit 3, said, the token revoked", async () => {
    let t = setup({ docker: { container: ours(true), arch: 's390x' } });
    let r = await t.run();
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/✖ there's no SonarScanner for Docker's architecture here \(s390x\)/);
    expect(t.s.revoked).toEqual(t.s.tokens);

    // amd64: only the arm64 one is there; the fake fetch knows SonarQube alone
    t = setup({ docker: { container: ours(true), arch: 'amd64' } });
    r = await t.run();
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/downloading SonarScanner .* for amd64 \(once, about 60 MB/);
    expect(r.out).toMatch(/✖ couldn't download https:\/\/binaries\.sonarsource\.com\/.*-linux-x64\.zip/);
    expect(scannerCall()).toBeUndefined();
    expect(t.s.revoked).toEqual(t.s.tokens);
  });

  it('the scanner failing: exit 3, the token revoked, the server stopped, the previous results gone', async () => {
    const t = setup({ docker: { container: ours(false), scanner: { status: 1 } } });
    mkdirSync(join(t.repo, '.scanboard', 'sonarqube'), { recursive: true });
    writeFileSync(t.results, '{"stale":true}');
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.out).toMatch(/✖ the scanner exited with 1/);
    expect(t.s.revoked).toEqual(t.s.tokens);
    expect(t.s.tokens).toHaveLength(1);
    expect(t.did('stop')).toBe(true);
    expect(existsSync(t.results)).toBe(false);
  });

  it("the server still processing: waited for; a token that won't revoke: a warning, not a failure", async () => {
    const t = setup({ docker: { container: ours(true) }, sonar: { queued: 2, revokeFails: true } });
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(t.s.requests.filter((x) => x === 'GET api/ce/component').length).toBeGreaterThanOrEqual(4);
    expect(r.out).toMatch(/⚠ couldn't revoke the scan's token: POST api\/user_tokens\/revoke: HTTP 403 Insufficient privileges/);
  });

  it("SonarQube's processing failing: exit 3 with its message", async () => {
    const t = setup({ docker: { container: ours(true) }, sonar: { nextStatus: 'FAILED' } });
    t.s.task = undefined;
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.out).toMatch(/✖ SonarQube's processing of the analysis ended FAILED: no message/);
  });

  it('a missing image that fails to pull: exit 3', async () => {
    const t = setup({ docker: { images: new Set() } });
    fakeTools(
      tool('docker', { status: 1, stderr: 'net/http: TLS handshake timeout' }, (a) => a[0] === 'pull'),
      ...fakeDocker(t.d, t.s),
    );
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.out).toContain(`✖ couldn't pull ${SONARQUBE_IMAGE}: net/http: TLS handshake timeout`);
  });

  it('issues past one page are all read; past the API limit of 10,000, the rest counted as not read', async () => {
    const one = issuesFor('x')[0];
    let t = setup();
    t.s.issues = Array.from({ length: 501 }, (_, i) => ({ ...one, component: `${t.key}:src/a.ts`, line: i + 1 }));
    let r = await t.run();
    expect(JSON.parse(readFileSync(t.results, 'utf8')).issues).toHaveLength(501);
    expect(t.s.requests.filter((x) => x === 'GET api/issues/search')).toHaveLength(2);
    expect(r.out).toMatch(/… and 451 more in results\.json/);

    t = setup();
    t.s.issues = Array.from({ length: 10_000 }, () => ({ ...one, component: `${t.key}:src/a.ts` }));
    t.s.total = 10_250;
    r = await t.run();
    const results = JSON.parse(readFileSync(t.results, 'utf8'));
    expect(results.issues).toHaveLength(10_000);
    expect(results.notRead).toBe(250);
    expect(r.out).toMatch(/10000 issue\(s\) \(and 250 more SonarQube's API doesn't hand out\)/);
  });

  it('settings and projects: exclusions, tests, the data folder; without the .NET SDK, C# said not analyzed', async () => {
    const t = setup({
      files: {
        'scanboard.json': JSON.stringify({
          projects: [
            { type: 'node', path: '.' },
            { type: 'dotnet', path: 'Api.slnx' },
          ],
          areas: { tests: ['spec/', 'conftest.py'] },
          sonarqube: { exclusions: ['test/fixtures/**', 'public\\vendor/**'] },
        }),
        'Api.slnx': '<Solution />',
      },
    });
    const r = await t.run();
    const props = scannerCall().args.filter((a) => a.startsWith('-D'));
    const tests = 'spec/**,conftest.py,**/*.test.*,**/*.spec.*,**/test_*.py,**/*_test.py,**/conftest.py';
    expect(props).toEqual([
      '-Dsonar.host.url=http://scanboard-sonarqube:9000',
      `-Dsonar.projectKey=${t.key}`,
      `-Dsonar.projectName=${t.repo.split(/[\\/]/).pop()}`,
      '-Dsonar.sources=.',
      '-Dsonar.tests=.',
      `-Dsonar.test.inclusions=${tests}`,
      `-Dsonar.exclusions=**/node_modules/**,test/fixtures/**,public/vendor/**,.scanboard/**,${tests}`,
      '-Dsonar.test.exclusions=**/node_modules/**,test/fixtures/**,public/vendor/**,.scanboard/**',
      '-Dsonar.working.directory=/tmp/scannerwork',
    ]);
    expect(JSON.parse(readFileSync(t.results, 'utf8'))).toMatchObject({
      scanner: SONAR_SCANNER_VERSION,
      notAnalyzed: ["C# and VB.NET: the .NET SDK isn't installed (SonarScanner for .NET builds the projects)"],
    });
    expect(r.out).toMatch(/Not analyzed: C# and VB.NET: the \.NET SDK isn't installed/);
  });
});

describe('scanboard tool sonarqube: coverage', () => {
  const COVERED = [
    { metric: 'coverage', value: '41.5' },
    { metric: 'lines_to_cover', value: '200' },
    { metric: 'uncovered_lines', value: '117' },
  ];

  it('coverage/lcov.info as Vitest writes it on Windows: as generic coverage, mounted for the scanner, the files changed since counted', async () => {
    const t = setup({ files: { 'src/b.ts': 'export const b = 2;\n' }, sonar: { measures: COVERED } });
    const lcov = (file: string) => `TN:\nSF:${file}\nDA:1,1\nLF:1\nLH:1\nend_of_record\n`;
    mkdirSync(join(t.repo, 'coverage'));
    const report = join(t.repo, 'coverage', 'lcov.info');
    // relative with backslashes, absolute in the repository, and one outside it (left out)
    writeFileSync(report, lcov('src\\a.ts') + lcov(join(t.repo, 'src', 'b.ts')) + lcov('../elsewhere/c.ts'));
    // written before src/b.ts last changed
    const old = new Date(Date.now() - 3_600_000);
    utimesSync(report, old, old);
    utimesSync(join(t.repo, 'src', 'a.ts'), old, old);
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);

    const out = join(t.repo, '.scanboard', 'sonarqube', 'coverage');
    const args = scannerCall().args;
    expect(args).toContain(`type=bind,source=${out},target=/tmp/coverage,readonly`);
    expect(args).toContain('-Dsonar.coverageReportPaths=/tmp/coverage/coverage.xml');
    const line1 = '    <lineToCover lineNumber="1" covered="true"/>';
    expect(readFileSync(join(out, 'coverage.xml'), 'utf8')).toBe(
      [
        '<coverage version="1">',
        '  <file path="src/a.ts">',
        line1,
        '  </file>',
        '  <file path="src/b.ts">',
        line1,
        '  </file>',
        '</coverage>',
        '',
      ].join('\n'),
    );
    expect(r.out).toContain('  coverage: coverage/lcov.info (LCOV), 2 file(s), 1 changed since it was written');
    expect(r.out).toContain(
      'Coverage: 41.5%, 83 of 200 lines (from coverage/lcov.info); coverage/lcov.info is older than 1 of its 2 files: run the tests again',
    );
    expect(JSON.parse(readFileSync(t.results, 'utf8'))).toMatchObject({
      measures: { coverage: 41.5, linesToCover: 200, uncoveredLines: 117 },
      coverageReports: [{ path: 'coverage/lcov.info', format: 'LCOV', files: 2, changedSince: 1 }],
    });
  });

  it("Python's Cobertura and .NET's LCOV merged: the files git sees, tests aside, no line past a file's end", async () => {
    const t = setup({
      files: {
        '.gitignore': '/.scanboard/\nobj/\n',
        'scanboard.json': JSON.stringify({ sonarqube: { coverage: ['coverage/coverage.xml', 'coverage/lcov.info'] } }),
        'pkg/app.py': 'a = 1\nif a:\n    b = 2\n',
        'tests/test_app.py': 'def test(): pass\n',
        'obj/Gen.g.cs': '// generated\n',
      },
      sonar: { measures: COVERED },
    });
    const line = (n: number, hits: number, extra = '') => `<line number="${n}" hits="${hits}" branch="False"${extra}/>`;
    const cobertura = [
      '\uFEFF<?xml version="1.0" ?>',
      '<coverage version="7.6" line-rate="0.75" branch-rate="0.5">',
      `  <sources><source>${join(t.repo, 'pkg')}</source></sources>`,
      '  <packages><package name="pkg"><classes>',
      // a class's lines twice, its methods' then its own; line 9 is past the file's end (the report is older)
      `    <class name="app.py" filename="app.py"><methods><method name="m"><lines>${line(1, 1)}</lines></method></methods>`,
      `      <lines>${line(1, 1)}<line number="2" hits="1" branch="True" condition-coverage="50% (1/2)"/>${line(3, 0)}${line(9, 1)}</lines></class>`,
      `    <class name="test_app.py" filename="${join(t.repo, 'tests', 'test_app.py')}"><lines>${line(1, 1)}</lines></class>`,
      '  </classes></package></packages>',
      '</coverage>',
    ].join('\n');
    const lcov = (file: string, body: string) => `SF:${file}\n${body}end_of_record\n`;
    mkdirSync(join(t.repo, 'coverage'));
    writeFileSync(join(t.repo, 'coverage', 'coverage.xml'), cobertura);
    // ReportGenerator's: absolute paths, the build's generated code (git ignores obj/) left out
    writeFileSync(
      join(t.repo, 'coverage', 'lcov.info'),
      lcov(join(t.repo, 'obj', 'Gen.g.cs'), 'DA:1,1\n') + lcov(join(t.repo, 'src', 'a.ts'), 'DA:1,0\nBRDA:1,0,0,1\nBRDA:1,0,1,-\n'),
    );
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(readFileSync(join(t.repo, '.scanboard', 'sonarqube', 'coverage', 'coverage.xml'), 'utf8')).toBe(
      [
        '<coverage version="1">',
        '  <file path="pkg/app.py">',
        '    <lineToCover lineNumber="1" covered="true"/>',
        '    <lineToCover lineNumber="2" covered="true" branchesToCover="2" coveredBranches="1"/>',
        '    <lineToCover lineNumber="3" covered="false"/>',
        '  </file>',
        '  <file path="src/a.ts">',
        '    <lineToCover lineNumber="1" covered="true" branchesToCover="2" coveredBranches="1"/>',
        '  </file>',
        '</coverage>',
        '',
      ].join('\n'),
    );
    expect(r.out).toContain('  coverage: coverage/coverage.xml (Cobertura), 1 file(s)');
    expect(r.out).toContain('  coverage: coverage/lcov.info (LCOV), 1 file(s)');
    expect(r.out).toContain('Coverage: 41.5%, 83 of 200 lines (from coverage/coverage.xml, coverage/lcov.info)');
  });

  it("no report: nothing mounted, SonarQube's 0% left out, and why; one that isn't LCOV, or covers nothing here, said so", async () => {
    const t = setup({ sonar: { measures: [{ metric: 'coverage', value: '0.0' }] } });
    const r = await t.run();
    expect(scannerCall().args.join(' ')).not.toMatch(/coverage/);
    expect(r.out).toContain('Coverage: not imported (coverage/lcov.info: not found (run the tests with coverage first))');
    const results = JSON.parse(readFileSync(t.results, 'utf8')) as SonarqubeResults;
    expect(results.measures.coverage).toBeUndefined();

    const u = setup({
      files: {
        'scanboard.json': JSON.stringify({ sonarqube: { coverage: ['coverage/cobertura.xml', 'other/lcov.info'] } }),
        'coverage/cobertura.xml': '<?xml version="1.0"?>\n<coverage version="1"><file path="a.ts"/></coverage>\n',
        'other/lcov.info': 'SF:/nowhere/x.ts\nend_of_record\n',
      },
    });
    const again = await u.run();
    expect(again.out).toContain(
      'Coverage: not imported (coverage/cobertura.xml: neither LCOV nor Cobertura XML; other/lcov.info: none of its files is in the repository (tests aside))',
    );
  });
});

describe('scanboard tool sonarqube: dotnet projects, with SonarScanner for .NET', () => {
  const files = {
    '.gitignore': '/.scanboard/\n*.log\n',
    'scanboard.json': JSON.stringify({
      projects: [
        { type: 'node', path: '.' },
        { type: 'dotnet', path: 'Shop.slnx' },
        { type: 'dotnet', path: 'tools/Tool.csproj' },
      ],
      sonarqube: { exclusions: ['wwwroot/lib/**'] },
    }),
    'Shop.slnx': '<Solution />',
    'Api/Api.csproj': '<Project />',
    'Api/Program.cs': 'return;\n',
    'tools/Tool.csproj': '<Project />',
  };
  /** the calls since `from` (each run of a test adds its own) */
  const sonarscanner = (from = 0) =>
    calls()
      .slice(from)
      .filter((c) => c.cmd.split(/[\\/]/).pop()!.startsWith('dotnet-sonarscanner'));
  const builds = () => calls().filter((c) => c.cmd === 'dotnet' && c.args[0] === 'build');

  it('installed once, begin, a build of each project in a copy of the repository, end; the token by the environment only', async () => {
    const t = setup({ docker: { container: ours(false) }, files, dotnet: { sdk: true } });
    writeFileSync(join(t.repo, 'notes.md'), 'untracked, not ignored\n');
    writeFileSync(join(t.repo, 'build.log'), 'ignored\n');
    mkdirSync(join(t.repo, '.scanboard'), { recursive: true });
    writeFileSync(join(t.repo, '.scanboard', 'old.json'), '{}');
    const r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);

    const out = join(t.repo, '.scanboard', 'sonarqube');
    const tools = join(out, `scanner-dotnet-${SONAR_SCANNER_DOTNET_VERSION}`);
    expect(calls().find((c) => c.cmd === 'dotnet' && c.args[0] === 'tool')!.args).toEqual([
      'tool',
      'install',
      'dotnet-sonarscanner',
      '--version',
      SONAR_SCANNER_DOTNET_VERSION,
      '--tool-path',
      tools,
    ]);
    const [begin, end] = sonarscanner();
    const copy = join(out, 'dotnet', 'src');
    const work = join(out, 'dotnet', 'work');
    expect(begin.args).toEqual([
      'begin',
      `/k:${t.key}`,
      `/n:${t.repo.split(/[\\/]/).pop()}`,
      '/install:false',
      `/d:sonar.host.url=${BASE}`,
      `/d:sonar.projectBaseDir=${copy}`,
      '/d:sonar.scanner.scanAll=true',
      '/d:sonar.scm.disabled=true',
      '/d:sonar.cs.roslyn.ignoreIssues=true',
      '/d:sonar.vbnet.roslyn.ignoreIssues=true',
      '/d:sonar.exclusions=**/node_modules/**,wwwroot/lib/**,Api/bin/**,Api/obj/**,tools/bin/**,tools/obj/**',
    ]);
    expect(end.args).toEqual(['end']);
    for (const c of [begin, end]) {
      expect(c.cwd).toBe(work);
      expect(JSON.parse(c.env!.SONARQUBE_SCANNER_PARAMS!)).toEqual({ 'sonar.token': 'squ_fake_1' });
      expect(c.env!.SONAR_USER_HOME).toBe(join(out, 'dotnet', 'home'));
      expect(c.args.join(' ')).not.toContain('squ_fake');
    }
    // each dotnet project built in the copy, its analysis pointed at begin's folder; the token not handed to the build
    expect(builds().map((c) => c.args)).toEqual(
      ['Shop.slnx', join('tools', 'Tool.csproj')].map((p) =>
        dotnetBuildArgs(
          join(copy, p),
          join(
            tools,
            '.store',
            'dotnet-sonarscanner',
            SONAR_SCANNER_DOTNET_VERSION,
            'dotnet-sonarscanner',
            SONAR_SCANNER_DOTNET_VERSION,
            'tools',
            'netcoreapp3.1',
            'any',
            'Targets',
            'SonarQube.Integration.targets',
          ),
          join(work, '.sonarqube'),
        ),
      ),
    );
    expect(builds()[0].env!.SONARQUBE_SCANNER_PARAMS).toBeUndefined();
    expect(builds()[0].env!.DOTNET_CLI_TELEMETRY_OPTOUT).toBe('1');
    // the copy: what git sees, untracked files included; not the ignored ones, nor the data folder
    expect(t.n.copies[0]).toEqual([
      '.gitignore',
      'Api/Api.csproj',
      'Api/Program.cs',
      'Shop.slnx',
      'notes.md',
      'package.json',
      'scanboard.json',
      'src/a.ts',
      'tools/Tool.csproj',
    ]);
    // removed after; no Docker scanner
    expect(existsSync(copy) || existsSync(work)).toBe(false);
    expect(t.did('run', '--rm')).toBe(false);
    expect(t.s.revoked).toEqual(t.s.tokens);
    expect(JSON.parse(readFileSync(t.results, 'utf8'))).toMatchObject({
      scanner: `SonarScanner for .NET ${SONAR_SCANNER_DOTNET_VERSION}`,
      notAnalyzed: [],
    });
    expect(r.out).toContain(`SonarScanner for .NET ${SONAR_SCANNER_DOTNET_VERSION} (dotnet projects)`);

    // the next scan: already installed
    const from = calls().length;
    await t.run();
    expect(
      calls()
        .slice(from)
        .some((c) => c.cmd === 'dotnet' && c.args[0] === 'tool'),
    ).toBe(false);
  });

  it('a project that fails to build: said, the others analyzed; none builds: the CLI scanner instead', async () => {
    const t = setup({
      docker: { container: ours(false) },
      files,
      dotnet: { sdk: true, build: (p) => (p === 'Tool.csproj' ? { status: 1 } : undefined) },
    });
    let r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(sonarscanner().map((c) => c.args[0])).toEqual(['begin', 'end']);
    expect(JSON.parse(readFileSync(t.results, 'utf8')).notAnalyzed).toEqual([
      "C# and VB.NET of dotnet tools/Tool.csproj: it didn't build (the errors are in the log)",
    ]);

    t.n.build = () => ({ status: 1 });
    const from = calls().length;
    r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(sonarscanner(from).map((c) => c.args[0])).toEqual(['begin']);
    expect(t.did('run', '--rm')).toBe(true);
    expect(r.out).toContain('no dotnet project built: the other files are analyzed without them');
    expect(JSON.parse(readFileSync(t.results, 'utf8'))).toMatchObject({ scanner: SONAR_SCANNER_VERSION });
    expect(JSON.parse(readFileSync(t.results, 'utf8')).notAnalyzed).toHaveLength(2);
  });

  it("the scanner can't be installed: the CLI scanner instead, and why; begin or end failing: exit 3, the token revoked", async () => {
    const t = setup({
      docker: { container: ours(false) },
      files,
      dotnet: { sdk: true, install: { status: 1, stderr: 'error NU1301: Unable to load the service index\nmore' } },
    });
    let r = await t.run();
    expect(r.code, r.out + r.err).toBe(1);
    expect(t.did('run', '--rm')).toBe(true);
    expect(JSON.parse(readFileSync(t.results, 'utf8')).notAnalyzed).toEqual([
      "C# and VB.NET: SonarScanner for .NET couldn't be installed (error NU1301: Unable to load the service index)",
    ]);

    t.n.install = undefined;
    t.n.begin = { status: 1 };
    r = await t.run();
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/✖ SonarScanner for \.NET's begin step exited with 1/);
    expect(t.s.revoked).toEqual(t.s.tokens);

    t.n.begin = undefined;
    t.n.end = { status: 2 };
    r = await t.run();
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/✖ SonarScanner for \.NET's end step exited with 2/);
  });
});

describe('scanboard tool sonarqube: --open, --stop, usage', () => {
  it('--open: the server started and left running, the project opened, the password shown', async () => {
    const t = setup({ docker: { container: ours(false, 'shown-1A!') } });
    const r = await t.run(['--open']);
    expect(r.code, r.out + r.err).toBe(0);
    expect(r.out).toContain(`SonarQube: ${BASE}/dashboard?id=${t.key}`);
    expect(r.out).toMatch(/Log in as admin, password shown-1A! \(the server answers on this machine only\)/);
    expect(t.did('stop')).toBe(false);
    expect(t.did('run', '--rm')).toBe(false);
    expect(calls().some((c) => /^(explorer|open|xdg-open)/.test(c.cmd) && c.args[0] === `${BASE}/dashboard?id=${t.key}`)).toBe(true);
  });

  it('--open before any scan of this repository: the home page, and how to scan', async () => {
    const t = setup({ docker: { container: ours(true) }, sonar: { projectExists: false } });
    const r = await t.run(['--open']);
    expect(r.code, r.out + r.err).toBe(0);
    expect(r.out).toContain(`SonarQube: ${BASE}\n`);
    expect(r.out).toMatch(/No analysis of this repository yet: scanboard tool sonarqube makes one/);
  });

  it('--stop: stops a running server; says so when none runs; a failure is exit 3', async () => {
    let t = setup({ docker: { container: ours(true) } });
    let r = await t.run(['--stop']);
    expect(r.code, r.out + r.err).toBe(0);
    expect(r.out).toMatch(/SonarQube server stopped/);
    expect(t.did('stop', '-t', '60', SERVER)).toBe(true);

    t = setup();
    r = await t.run(['--stop']);
    expect(r.code, r.out + r.err).toBe(0);
    expect(r.out).toMatch(/The SonarQube server is not running/);

    t = setup({ docker: { container: ours(true) } });
    fakeTools(
      tool('docker', { status: 1, stderr: 'permission denied' }, (a) => a[0] === 'stop'),
      ...fakeDocker(t.d, t.s),
    );
    r = await t.run(['--stop']);
    expect(r.code, r.out + r.err).toBe(3);
    expect(r.err).toMatch(/Couldn't stop the SonarQube server: permission denied/);
  });

  it('usage: --help, an unknown option, two of the options at once, Docker not running', async () => {
    const t = setup();
    let r = await t.run(['--help']);
    expect(r.code, r.out + r.err).toBe(0);
    expect(r.out).toMatch(/^Usage: scanboard tool sonarqube \[--keep-server \| --open \| --stop\]/);
    r = await t.run(['--nope']);
    expect(r.code, r.out + r.err).toBe(2);
    expect(r.err).toMatch(/Unknown option '--nope'[\s\S]*Usage:/);
    r = await t.run(['--open', '--stop']);
    expect(r.code, r.out + r.err).toBe(2);
    expect(r.err).toMatch(/Give one of --keep-server, --open and --stop/);

    fakeTools(tool('docker', { status: 1, stderr: 'Cannot connect to the Docker daemon' }));
    r = await t.run();
    expect(r.code, r.out + r.err).toBe(2);
    expect(r.err).toMatch(/Docker is not running: SonarQube runs in containers/);
  });
});

describe('sonarqube-server: the pure parts', () => {
  it('projectKey: the folder name and 6 hex of the path, case-blind on Windows, safe characters only', () => {
    expect(projectKey('/home/me/web', 'linux')).toMatch(/^web-[0-9a-f]{6}$/);
    expect(projectKey('/home/me/web', 'linux')).not.toBe(projectKey('/home/you/web', 'linux'));
    expect(projectKey('C:\\Code\\Web', 'win32')).toBe(projectKey('c:\\code\\web', 'win32').replace(/^web/, 'Web'));
    expect(projectKey('/srv/my app (2)', 'linux')).toMatch(/^my-app-2-?-[0-9a-f]{6}$/);
    expect(projectKey('/srv/.hidden', 'linux')).toMatch(/^hidden-[0-9a-f]{6}$/);
    expect(projectKey('/', 'linux')).toMatch(/^project-[0-9a-f]{6}$/);
  });

  it('testGlobs: areas.tests prefixes as globs, exact names kept, the root left out, test files by name added', () => {
    expect(testGlobs(['test/', 'conftest.py', './', '.', 'test/'])).toEqual([
      'test/**',
      'conftest.py',
      '**/*.test.*',
      '**/*.spec.*',
      '**/test_*.py',
      '**/*_test.py',
      '**/conftest.py',
    ]);
  });

  it('scannerRunArgs: no data folder in the project, nothing more left out than node_modules', () => {
    const args = scannerRunArgs({ root: '/r', scanner: '/s', key: 'r-abc123', exclusions: [], tests: [] });
    expect(args).toContain('-Dsonar.test.exclusions=**/node_modules/**');
    expect(args.find((a) => a.startsWith('-Dsonar.exclusions='))).toBe(
      '-Dsonar.exclusions=**/node_modules/**,**/*.test.*,**/*.spec.*,**/test_*.py,**/*_test.py,**/conftest.py',
    );
    expect(scannerRunArgs({ root: '/', scanner: '/s', key: 'k', exclusions: [], tests: [] })).toContain('-Dsonar.projectName=k');
  });

  it('the .NET path: build output left out per project, begin without the token, a full build with the analysis targets', () => {
    expect(buildOutputGlobs(['Api/Api.csproj', 'Api\\Other.fsproj', 'App.vbproj', 'src/web/web.csproj'])).toEqual([
      'bin/**',
      'obj/**',
      'Api/bin/**',
      'Api/obj/**',
      'src/web/bin/**',
      'src/web/obj/**',
    ]);
    const begin = dotnetBeginArgs({ key: 'k', name: 'n', hostUrl: 'http://127.0.0.1:1', copy: '/c', exclusions: [] });
    expect(begin.slice(0, 4)).toEqual(['begin', '/k:k', '/n:n', '/install:false']);
    expect(begin).toContain('/d:sonar.exclusions=**/node_modules/**');
    expect(begin.join(' ')).not.toMatch(/token|login/);
    expect(dotnetBuildArgs('/c/A.sln', '/t/S.targets', '/w/.sonarqube')).toEqual([
      'build',
      '/c/A.sln',
      '--no-incremental',
      '-nologo',
      '-v:q',
      '-clp:ErrorsOnly;Summary',
      '-p:CustomBeforeMicrosoftCommonTargets=/t/S.targets',
      '-p:SonarQubeTempPath=/w/.sonarqube',
    ]);
  });

  it('coverage: LCOV and Cobertura read, merged line by line, written as generic coverage; and in words', () => {
    expect(readCoverage('<?xml version="1.0"?>\n<coverage version="1"/>')).toBeUndefined();
    expect(readCoverage('just text')).toBeUndefined();
    // LCOV: a file's two records merged (the most of each), branches counted, "-" never taken
    const lcov = readCoverage(
      'TN:\r\nSF:src\\a.ts\r\nDA:1,0\r\nDA:2,3\r\nBRDA:2,0,0,1\r\nBRDA:2,0,1,-\r\nBRDA:2,0,2,0\r\nend_of_record\r\nSF:src\\a.ts\r\nDA:1,2\r\nend_of_record\r\n',
    )!;
    expect(lcov.format).toBe('LCOV');
    expect([...lcov.files.keys()]).toEqual(['src\\a.ts']);
    expect([...lcov.files.get('src\\a.ts')!]).toEqual([
      [1, { hits: 2 }],
      [2, { hits: 3, branches: 3, coveredBranches: 1 }],
    ]);
    // Cobertura: its sources, a file name with an entity, a class's lines twice
    const cob = readCoverage(
      '<coverage line-rate="1"><sources><source> /r/src </source></sources><class filename="a&amp;b.py"><lines><line number="4" hits="0"/></lines>' +
        '<lines><line number="4" hits="5" branch="true" condition-coverage="100% (2/2)"/></lines></class><class name="x"><line number="1" hits="1"/></class></coverage>',
    )!;
    expect(cob.format).toBe('Cobertura');
    expect(cob.sources).toEqual(['/r/src']);
    expect([...cob.files]).toEqual([['a&b.py', new Map([[4, { hits: 5, branches: 2, coveredBranches: 2 }]])]]);
    // generic coverage: sorted, escaped, no line past the file's end, a file with none left out
    expect(genericCoverageXml(cob.files)).toContain('<file path="a&amp;b.py">');
    expect(genericCoverageXml(new Map([...lcov.files, ['b.ts', new Map([[7, { hits: 1 }]])]]), (p) => (p === 'b.ts' ? 6 : 1))).toBe(
      [
        '<coverage version="1">',
        '  <file path="src\\a.ts">',
        '    <lineToCover lineNumber="1" covered="true"/>',
        '  </file>',
        '</coverage>',
        '',
      ].join('\n'),
    );

    const m = { ratings: {}, languages: {}, coverage: 80, linesToCover: 1000, uncoveredLines: 200 };
    expect(coverageText(m, undefined)).toBeUndefined();
    expect(coverageText(m, [])).toBe('not imported ("sonarqube.coverage" is empty)');
    expect(coverageText(m, [{ path: 'web/coverage/lcov.info', files: 3, changedSince: 0 }])).toBe(
      '80%, 800 of 1,000 lines (from web/coverage/lcov.info)',
    );
    expect(coverageText({ ratings: {}, languages: {} }, [{ path: 'coverage/lcov.info', files: 1, changedSince: 0 }])).toBe(
      'not measured: SonarQube analyzed none of the files in coverage/lcov.info',
    );
    // the scanner and SonarScanner for .NET: the report, when there is one
    expect(scannerRunArgs({ root: '/r', scanner: '/s', key: 'k', exclusions: [], tests: [], coverageDir: '/d/cov' })).toEqual(
      expect.arrayContaining([
        'type=bind,source=/d/cov,target=/tmp/coverage,readonly',
        '-Dsonar.coverageReportPaths=/tmp/coverage/coverage.xml',
      ]),
    );
    expect(dotnetBeginArgs({ key: 'k', name: 'n', hostUrl: 'h', copy: '/c', exclusions: [], coverage: '/d/cov/coverage.xml' })).toContain(
      '/d:sonar.coverageReportPaths=/d/cov/coverage.xml',
    );
  });

  it('readMeasures: MQR metrics first, the classic ones as fallback, ratings as letters, languages split', () => {
    expect(
      readMeasures([
        { metric: 'sqale_index', value: '90' },
        { metric: 'sqale_debt_ratio', value: '1.5' },
        { metric: 'software_quality_maintainability_rating', value: '2.0' },
        { metric: 'software_quality_reliability_rating', value: '5.0' },
        { metric: 'ncloc_language_distribution', value: 'py=10;bad;css=x' },
        { metric: 'ncloc' },
      ]),
    ).toEqual({
      ncloc: undefined,
      functions: undefined,
      complexity: undefined,
      cognitiveComplexity: undefined,
      duplicatedLinesDensity: undefined,
      duplicatedBlocks: undefined,
      technicalDebtMinutes: 90,
      debtRatio: 1.5,
      ratings: { maintainability: 'B', reliability: 'E' },
      languages: { py: 10 },
      coverage: undefined,
      linesToCover: undefined,
      uncoveredLines: undefined,
    });
    expect(ratingLetter('1.0')).toBe('A');
    expect(ratingLetter(undefined)).toBeUndefined();
  });

  it('readIssues: every impact kept (an unknown one aside), an issue on the project has no file, a line without a range', () => {
    const repo = tempRepo({ 'a.py': 'x = 1\n  y = 2  \n' });
    const keyOf = codeKeys(repo);
    const read = readIssues(
      [
        {
          rule: 'python:S1',
          component: 'k:a.py',
          line: 2,
          message: 'm',
          impacts: [
            { softwareQuality: 'SECURITY', severity: 'HIGH' },
            { softwareQuality: 'MAINTAINABILITY', severity: 'LOW' },
            { softwareQuality: 'PORTABILITY', severity: 'LOW' },
          ],
        },
        { rule: 'python:S2', component: 'k', message: 'project-wide' },
      ],
      [{ key: 'python:S1', name: 'Rule one', lang: 'py' }],
      'k',
      keyOf,
    );
    expect(read[0]).toEqual({
      rule: 'python:S1',
      ruleName: 'Rule one',
      language: 'py',
      file: 'a.py',
      line: 2,
      endLine: 2,
      message: 'm',
      effort: undefined,
      impacts: [
        { quality: 'SECURITY', severity: 'HIGH' },
        { quality: 'MAINTAINABILITY', severity: 'LOW' },
      ],
      key: keyOf('python:S1', 'a.py', 2, 2),
    });
    // the code, not the line number: the same issue moved down a line has the same key
    expect(read[0].key).toBe(codeKeys(tempRepo({ 'a.py': '\nx = 1\ny = 2\n' }))('python:S1', 'a.py', 3, 3));
    expect(read[1]).toMatchObject({ rule: 'python:S2', file: undefined, line: undefined, impacts: [], ruleName: undefined });
  });

  it('serverState and serverPort: read from docker, odd answers survived', () => {
    const answer =
      (stdout: string, status = 0): Docker =>
      () =>
        ({ status, stdout, stderr: '' }) as ReturnType<Docker>;
    expect(serverState(answer('', 1))).toEqual({ exists: false });
    expect(serverState(answer('false null\n'))).toEqual({ exists: true, running: false, image: undefined, password: undefined });
    expect(serverState(answer('true {not json\n'))).toMatchObject({ exists: true, running: true, image: undefined });
    expect(serverPort(answer('127.0.0.1:51125\n[::1]:51126\n'))).toBe(51125);
    expect(serverPort(answer('', 1))).toBeUndefined();
  });

  it("SonarApi: SonarQube's error messages, or the text when it isn't JSON; valid() false on any failure", async () => {
    const replies = [
      new Response(JSON.stringify({ errors: [{ msg: 'a' }, { msg: 'b' }] }), { status: 400 }),
      new Response('<html>Bad gateway</html>', { status: 502 }),
      new Response('', { status: 500 }),
    ];
    vi.stubGlobal('fetch', async () => replies.shift() ?? Promise.reject(new TypeError('fetch failed')));
    const api = new SonarApi('http://x', 'admin', 'p');
    await expect(api.call('GET', 'api/a')).rejects.toThrow(/^GET api\/a: HTTP 400 a; b$/);
    await expect(api.call('POST', 'api/b', { x: 1 })).rejects.toThrow(/^POST api\/b: HTTP 502 <html>Bad gateway<\/html>$/);
    await expect(api.call('GET', 'api/c')).rejects.toMatchObject({ status: 500, message: 'GET api/c: HTTP 500' });
    expect(await api.valid()).toBe(false);
    expect([0, 1, 2, 3, 10].map(backoff)).toEqual([250, 500, 1000, 2000, 2000]);
  });
});
