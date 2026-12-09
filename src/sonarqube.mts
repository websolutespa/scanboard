/**
 * Code quality from SonarQube Community Build, in Docker (no local install): the maintainability and reliability
 * issues of the files git sees, and SonarQube's measures of the code.
 *
 *   scanboard tool sonarqube                  # scan, read the results, stop the server if this scan started it
 *   scanboard tool sonarqube --keep-server    # the same, the server left running (as "sonarqube.keepServer": true)
 *   scanboard tool sonarqube --open           # start the server, open this repository's project in the browser
 *   scanboard tool sonarqube --stop           # stop the server
 *
 * The server, shared by every repository on the machine, and the scanner: sonarqube-server.mts. Security issues and
 * hotspots are never read: Semgrep, CodeQL and gitleaks own security, and Community Build has no taint analysis.
 * Settings: sonarqube.exclusions (tracked files SonarQube leaves out; git-ignored ones are already out) and
 * sonarqube.keepServer in scanboard.json; areas.tests decides what SonarQube reads as tests.
 *
 * Nothing leaves the machine: the server and the scanner run locally, telemetry and the update centre off; the two
 * images come from Docker Hub, pinned by digest. The sources are mounted read-only.
 *
 * Output in <dataDir>/sonarqube/: results.json (the issues and the measures, for `scanboard`; a hash of each issue's
 * code, never the code itself). Exit code: 0 clean · 1 issues · 2 usage error or Docker not running · 3 SonarQube
 * failed.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { createSteps, fmt, openInBrowser } from './cli-steps.mjs';
import { codeKeys } from './code-key.mjs';
import { loadProjectOrExit } from './config.mjs';
import {
  backoff,
  createServer,
  docker,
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
  SONAR_SCANNER_IMAGE,
  SONAR_SCANNER_VERSION,
  SONARQUBE_IMAGE,
  SONARQUBE_VERSION,
  startServer,
  stopServer,
  newPassword,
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
  console.error('Docker is not running: SonarQube runs in containers (sonarqube, sonarsource/sonar-scanner-cli).');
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

async function readResults(api: SonarApi, version: string, executedAt?: string): Promise<SonarqubeResults> {
  const issues: RawIssue[] = [];
  const rules: RawRule[] = [];
  let total = 0;
  for (let p = 1; p * PAGE <= ISSUES_LIMIT; p++) {
    const r = await api.call<{ total?: number; paging?: { total: number }; issues: RawIssue[]; rules?: RawRule[] }>(
      'GET',
      'api/issues/search',
      {
        components: key,
        impactSoftwareQualities: 'MAINTAINABILITY,RELIABILITY',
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
  return {
    sonarqube: version,
    scanner: SONAR_SCANNER_VERSION,
    projectKey: key,
    analyzedAt: executedAt,
    measures: readMeasures(measured.component.measures),
    mostComplex: await topFiles(api, 'cognitive_complexity'),
    mostDuplicated: await topFiles(api, 'duplicated_lines'),
    issues: readIssues(issues, rules, key, codeKeys(root)),
    notRead: Math.max(0, total - issues.length),
    notAnalyzed: project.projects.some((p) => p.type === 'dotnet') ? ['C#'] : [],
  };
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
  log(`SonarQube scan · project ${key} · SonarQube ${SONARQUBE_VERSION}, SonarScanner ${SONAR_SCANNER_VERSION}`);

  const server = await step('SonarQube server', ensureServer);

  const before = await step('Scan', async () => {
    ensureImage(SONAR_SCANNER_IMAGE);
    const previous = await lastTask(server.api);
    // a token for this scan alone, revoked whatever happens
    const name = `scanboard-${key}-${Date.now()}`;
    const { token } = await server.api.call<{ token: string }>('POST', 'api/user_tokens/generate', { name, type: 'GLOBAL_ANALYSIS_TOKEN' });
    try {
      const dockerArgs = scannerRunArgs({
        root,
        key,
        exclusions: project.config.sonarqube.exclusions,
        tests: project.config.areas.tests,
        dataInProject: project.dataInProject,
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
    const r = await readResults(server.api, version, done.executedAt);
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
    `Maintainability ${m.ratings.maintainability ?? '—'} · reliability ${m.ratings.reliability ?? '—'} · duplication ${m.duplicatedLinesDensity ?? 0}% · cognitive complexity ${m.cognitiveComplexity ?? 0} · technical debt ${m.technicalDebtMinutes ?? 0} min`,
  );
  if (results.notAnalyzed.length) console.log(`Not analyzed: ${results.notAnalyzed.join(', ')} (SonarQube needs a build for it)`);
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
