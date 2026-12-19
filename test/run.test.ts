/**
 * `scanboard` (src/run.mts) in a temporary repository, every tool faked (test/harness.mts), fetch stubbed
 * (test/run-helpers.mts): the arguments, each check but audit (test/run-audit.test.ts) with its tool's output, missing
 * or failing, the files written in the data folder, the summary, suppressions, the baseline and the exit codes.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { CHECK_NAMES, type GitleaksResults, type ScoutSarif, type SecurityFinding, type SemgrepResults } from '../src/findings.mjs';
import type { SonarqubeResults } from '../src/sonarqube-server.mjs';
import { calls, fakeTools, tempDir, tempRepo, tool, type Call, type Handler, type Reply } from './harness.mjs';
import { argAfter, butExploit, cachedCatalogue, config, isolate, json, results, sample, scan, security } from './run-helpers.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const env = isolate();

// ---------- the tools' output

const scoutSarif: ScoutSarif = {
  runs: [
    {
      tool: {
        driver: {
          name: 'docker scout',
          version: '1.28.0',
          rules: [
            {
              id: 'CVE-2026-107891',
              helpUri: 'https://scout.docker.com/v/CVE-2026-107891',
              properties: {
                'security-severity': '8.1',
                cvssV3_severity: 'HIGH',
                affected_version: '<1.2.6-r6',
                fixed_version: '1.2.6-r6',
                purls: ['pkg:apk/alpine/musl@1.2.6-r3?os_name=alpine&os_version=3.24'],
              },
            },
            { id: 'CVE-2026-2', properties: { cvssV3_severity: 'LOW', fixed_version: 'not fixed', purls: ['pkg:npm/%40scope/pkg@2.0.0'] } },
          ],
        },
      },
      results: [
        { ruleId: 'CVE-2026-107891', locations: [{ physicalLocation: { artifactLocation: { uri: '/lib/ld-musl-x86_64.so.1' } } }] },
        { ruleId: 'CVE-2026-2', locations: [] },
      ],
    },
  ],
};

const gitleaksResults = (image: string): GitleaksResults => ({
  gitleaks: '8.30.1',
  scans: [
    {
      scan: 'history',
      target: '40 commits',
      ms: 900,
      leaks: [
        {
          rule: 'own-secret-openai-api-key',
          description: 'OPENAI_API_KEY from .env',
          own: true,
          file: 'notes.txt',
          line: 3,
          commit: 'abcdef1234567890',
          fingerprint: 'abcdef12:notes.txt:own-secret-openai-api-key:3',
        },
      ],
    },
    {
      scan: 'tree',
      target: 'working tree',
      ms: 500,
      leaks: [
        {
          rule: 'generic-api-key',
          description: 'Generic API Key',
          own: false,
          file: 'scripts/x.mts',
          line: 7,
          fingerprint: 'scripts/x.mts:generic-api-key:7',
        },
      ],
    },
    { scan: 'image', image: image, target: 'image', ms: 0, skipped: 'no local image' },
  ],
});

const semgrepResult = (key: string, o: Partial<SemgrepResults['results'][number]> = {}): SemgrepResults['results'][number] => ({
  rule: 'javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring',
  severity: 'WARNING',
  message: 'Detected string concatenation with a non-literal variable in a util.format / console.log function.',
  file: 'src/app.js',
  line: 3,
  key,
  cwe: ['CWE-134: Use of Externally-Controlled Format String'],
  owasp: [],
  autofix: false,
  ...o,
});

const semgrepResults = (results: SemgrepResults['results'], o: Partial<SemgrepResults> = {}): SemgrepResults => ({
  semgrep: '1.186.0',
  configs: ['p/default', 'p/dockerfile'],
  signedIn: false,
  scanned: 12,
  proOnlyRules: [],
  errorFiles: 0,
  results,
  ...o,
});

const codeqlSarif = (o: { rule?: string; file?: string; version?: string; extracted?: number } = {}) =>
  JSON.stringify({
    runs: [
      {
        tool: {
          driver: {
            name: 'CodeQL',
            semanticVersion: o.version,
            rules: [
              {
                id: o.rule ?? 'js/reflected-xss',
                shortDescription: { text: 'Reflected cross-site scripting' },
                properties: { 'security-severity': '6.1', tags: ['security', 'external/cwe/cwe-079'] },
              },
            ],
          },
        },
        invocations: [
          {
            toolExecutionNotifications: Array.from({ length: o.extracted ?? 0 }, () => ({
              descriptor: { id: 'js/diagnostics/successfully-extracted-files' },
            })),
          },
        ],
        results: [
          {
            ruleId: o.rule ?? 'js/reflected-xss',
            message: { text: 'Cross-site scripting vulnerability due to a user-provided value.' },
            locations: [{ physicalLocation: { artifactLocation: { uri: o.file ?? 'src/app.js' }, region: { startLine: 2 } } }],
            partialFingerprints: { primaryLocationLineHash: 'abc123:1' },
          },
        ],
      },
    ],
  });

// ---------- fakes

const data = (repo: string, ...p: string[]) => join(repo, '.scanboard', ...p);
const write = (path: string, text: string) => {
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, text);
};

/** One of scanboard's scanner scripts (gitleaks, semgrep, codeql), started with node. */
const scanner = (name: string, answer: Reply | ((c: Call) => Reply)): Handler =>
  tool('node', answer, (a) => a.some((x) => new RegExp(`[\\\\/]${name}\\.m[jt]s$`).test(x)));
/** A scanner script that can't be started (no process left to start it with). */
const notStarting: Reply = { status: null, error: Object.assign(new Error('spawn node EMFILE'), { code: 'EMFILE' }) };

/** Trivy's report when no other is given: a clean image */
const CLEAN_TRIVY = JSON.stringify({ SchemaVersion: 2, Trivy: { Version: '0.76.2' }, Results: [] });

/**
 * Docker running, `image` built at `created`, the scout plugin there, its scan writing scoutSarif; Trivy saving the
 * image and writing `trivy` (a clean report by default) into the work folder it mounts.
 */
const docker = (o: { created?: string; sarif?: ScoutSarif; trivy?: string } = {}): Handler[] => [
  tool('docker', { stdout: '28.3.0' }, (a) => a[0] === 'version'),
  tool(
    'docker',
    { stdout: o.created ?? new Date(Date.now() + 60_000).toISOString() },
    (a) => a[0] === 'image' && a.includes('{{.Created}}'),
  ),
  tool('docker', { stdout: 'version: v1.18.0' }, (a) => a[0] === 'scout' && a[1] === 'version'),
  tool(
    'docker',
    (c) => ({ effect: () => writeFileSync(argAfter(c, '--output'), JSON.stringify(o.sarif ?? scoutSarif)) }),
    (a) => a[0] === 'scout' && a[1] === 'cves',
  ),
  tool(
    'docker',
    (c) => ({ effect: () => writeFileSync(argAfter(c, '-o'), 'tar') }),
    (a) => a[0] === 'save',
  ),
  tool(
    'docker',
    (c) => ({
      effect: () => {
        const work = /source=([^,]+),target=\/work$/.exec(c.args.find((x) => x.endsWith('target=/work')) ?? '')![1];
        writeFileSync(join(work, 'results.json'), o.trivy ?? CLEAN_TRIVY);
      },
    }),
    (a) => a[0] === 'run' && a.includes('image'),
  ),
];

/** `docker run … trivy config`: writes the report (or answers `reply`) */
const iacWrites = (repo: string, report: string | null, reply?: Reply): Handler =>
  tool(
    'docker',
    reply ?? { effect: () => report !== null && write(data(repo, 'iac', 'results.json'), report) },
    (a) => a[0] === 'run' && a.includes('config'),
  );

const semgrepWrites = (repo: string, r: SemgrepResults, status = 1): Handler =>
  scanner('semgrep', { status, effect: () => write(data(repo, 'semgrep', 'results.json'), JSON.stringify(r)) });

const commandLine = (c: Call) => [basename(c.cmd).replace(/\.exe$/i, ''), ...c.args].join(' ');
const ran = (pattern: RegExp) => calls().filter((c) => pattern.test(commandLine(c)));

const sonarResults = (o: Partial<SonarqubeResults> = {}): SonarqubeResults => ({
  sonarqube: '26.12.0.136340',
  scanner: '8.5.0.16571',
  projectKey: 'x-abc123',
  measures: { ncloc: 8201, ratings: { maintainability: 'A', reliability: 'D' }, languages: { web: 66, ts: 8116 } },
  mostComplex: [{ file: 'src/app.ts', value: 42 }],
  mostDuplicated: [],
  notRead: 0,
  notAnalyzed: [],
  issues: [
    {
      rule: 'typescript:S2871',
      ruleName: 'sort() should use a compare function',
      file: 'src/app.ts',
      line: 3,
      message: 'Provide a compare function.',
      impacts: [{ quality: 'RELIABILITY', severity: 'HIGH' }],
      key: 'aaaa0000bbbb1111',
    },
  ],
  ...o,
});
const sonarWrites = (repo: string, r: SonarqubeResults, status = 1): Handler =>
  scanner('sonarqube', { status, effect: () => write(data(repo, 'sonarqube', 'results.json'), JSON.stringify(r)) });

describe('the arguments', () => {
  it('--help: the usage, nothing written', async () => {
    const repo = tempRepo({});
    fakeTools();
    const r = await scan(repo, ['--help']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/^Usage: scanboard \[audit\] \[eol\]/);
    expect(existsSync(data(repo))).toBe(false);
  });

  it('an unknown option, an unknown check, a severity that is none, --report-only with checks: exit 2 with the usage', async () => {
    const repo = tempRepo({});
    fakeTools();
    const option = await scan(repo, ['--nope']);
    expect(option.code).toBe(2);
    expect(option.err).toMatch(/Unknown option '--nope'[\s\S]*Usage: scanboard/);

    const check = await scan(repo, ['audit', 'lint']);
    expect(check.code).toBe(2);
    expect(check.err).toMatch(/Unknown check "lint": use audit, eol, image, secrets, iac, semgrep, codeql, sonarqube\./);
    // the checks 0.10.0 merged: said where they went
    const renamed = await scan(repo, ['trivy']);
    expect(renamed.code).toBe(2);
    expect(renamed.err).toMatch(/"trivy" is now part of "image", which runs Docker Scout and Trivy on the image: scanboard image/);

    const severity = await scan(repo, ['--fail-on', 'urgent']);
    expect(severity.code).toBe(2);
    expect(severity.err).toMatch(
      /--fail-on takes a severity: critical, high, medium, low, note; or exploited; or both with a comma \(high,exploited\)\./,
    );
    for (const value of ['high,low', 'exploited,urgent', 'high,exploited,note', '']) {
      const r = await scan(repo, ['--fail-on', value]);
      expect(r.code, value).toBe(2);
      expect(r.err, value).toMatch(/--fail-on takes a severity/);
    }

    for (const argv of [
      ['--report-only', 'eol'],
      ['--report-only', '--build'],
    ]) {
      const r = await scan(repo, argv);
      expect(r.code).toBe(2);
      expect(r.err).toBe('--report-only runs nothing: drop the checks and --build, or drop --report-only.');
    }
    expect(existsSync(data(repo))).toBe(false);
  });

  it('a config that is not valid: exit 2 before anything runs', async () => {
    const repo = tempRepo({ 'scanboard.json': '{ "checks": ["audit", "lint"] }' });
    fakeTools();
    const r = await scan(repo, ['eol']);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/"checks" must list some of/);
    expect(calls().filter((c) => basename(c.cmd) !== 'git')).toEqual([]);
  });
});

describe('--report-only', () => {
  it('nothing run yet: every configured check "not run yet", the reports and the assessment written, exit 0, no tool started', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['eol', 'semgrep'] }) });
    fakeTools();
    const r = await scan(repo, ['--report-only']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/\] Security report from the last results/);
    expect(r.out).toMatch(/^ {2}eol {6}not run yet$/m);
    expect(r.out).toMatch(/^ {2}semgrep {2}not run yet$/m);
    expect(r.out).toMatch(/Open findings: 0\n/);
    expect(r.out).toMatch(/Report: {3}.*report\.html {3}\(--open opens it in the browser\)/);
    expect(r.out).not.toMatch(/Logs:/);
    for (const f of ['report.md', 'report.html', 'findings.json', 'findings.sarif']) expect(existsSync(security(repo, f))).toBe(true);
    for (const f of ['assessment.html', 'assessment.md', 'assessment.cdx.json']) expect(existsSync(security(repo, f))).toBe(true);
    expect(r.out).toContain(
      `          ${security(repo, 'assessment.html')}   (the assessment for stakeholders: --open opens it too; also assessment.md)`,
    );
    expect(r.out).toContain(`          ${security(repo, 'assessment.cdx.json')}   (CycloneDX VDR)`);
    const findings = json(security(repo, 'findings.json'));
    expect(findings.checks).toEqual([
      { check: 'eol', status: 'not-run' },
      { check: 'semgrep', status: 'not-run' },
    ]);
    expect(findings).toMatchObject({ open: [], suppressed: [], fixed: [], suppressionProblems: [], branch: 'main', dirty: false });
    expect(json(security(repo, 'findings.sarif')).version).toBe('2.1.0');
    expect(calls().filter((c) => basename(c.cmd) !== 'git')).toEqual([]);
  });

  it('scanboard.json that is not JSON, or "suppressions" not a list of entries: exit 2, the file named', async () => {
    const repo = tempRepo({ 'scanboard.json': '{ "suppressions": [' });
    fakeTools();
    const r = await scan(repo, ['--report-only']);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/^scanboard\.json is not valid JSON: /);
    for (const suppressions of [{}, ['codeql-1a2b3c4d']]) {
      writeFileSync(join(repo, 'scanboard.json'), JSON.stringify({ suppressions }));
      const bad = await scan(repo, ['--report-only']);
      expect(bad.code).toBe(2);
      expect(bad.err).toBe('scanboard.json: "suppressions" must be a list of entries ({ "id", "reason", "expires" })');
    }
  });
});

describe('eol', () => {
  it('the cached catalogue: a runtime past its end of life, eol.json, nothing downloaded, exit 1', async () => {
    const repo = tempRepo({
      'package.json': '{ "name": "web" }',
      '.nvmrc': '16\n',
      'scanboard.json': config({ checks: ['eol'] }),
      '.gitignore': '/.scanboard/\n',
    });
    write(security(repo, 'eol-catalogue.json'), cachedCatalogue(1));
    fakeTools();
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/\] Security checks: eol, in parallel · main at [0-9a-f]{7,}\n/);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ eol: 1 finding\(s\) \(/)]);
    expect(env.fetch().urls).toEqual([]);
    const report = json(security(repo, 'eol.json'));
    expect(report.pins).toEqual([expect.objectContaining({ product: 'nodejs', version: '16', file: '.nvmrc' })]);
    expect(report.hits).toHaveLength(1);
    const result = json(security(repo, 'checks', 'eol.json'));
    expect(result).toMatchObject({ check: 'eol', status: 'findings', tool: 'endoflife.date', report: '.scanboard/security/eol.json' });
    expect(result.target).toMatch(/^runtimes, frameworks and images: 1 version read, endoflife\.date of \d{4}-\d{2}-\d{2}$/);
    expect(json(security(repo, 'findings.json')).open).toEqual([expect.objectContaining({ check: 'eol', rule: 'eol/nodejs' })]);
    expect(readFileSync(security(repo, 'report.md'), 'utf8')).toMatch(/Node\.js 16/);
    expect(r.out).toMatch(/Open findings: 1\n {2}eol-[0-9a-f]{8} {2}\w+ +\S+ +Node\.js 16 .* · \.nvmrc:1/);
    expect(r.out).toMatch(/Logs: {5}.*logs/);
    expect(existsSync(security(repo, 'logs', 'eol.log'))).toBe(true);
    expect(existsSync(security(repo, 'checks', 'eol.running.json'))).toBe(false);
  });

  it('WordPress outside Composer: core behind its line in eol; audit lists core, plugins and themes, says they are not checked', async () => {
    const wp = (name: string) => readFileSync(join(import.meta.dirname, 'samples', 'wordpress', `${name}.sample`), 'utf8');
    const repo = tempRepo({
      'index.php': '<?php\n',
      'wp-includes/version.php': wp('version.php'),
      'wp-content/plugins/hello.php': wp('hello.php'),
      'wp-content/plugins/akismet/akismet.php': wp('akismet.php'),
      'wp-content/themes/twentytwentyfive/style.css': wp('style.css'),
      'scanboard.json': config({ checks: ['audit', 'eol'] }),
      '.gitignore': '/.scanboard/\n',
    });
    write(security(repo, 'eol-catalogue.json'), cachedCatalogue(1));
    fakeTools();
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    // its PHP files are pages for the front-end libraries' part: clean for those, the rest said not checked
    expect(json(security(repo, 'checks', 'audit.json'))).toMatchObject({
      status: 'clean',
      target: expect.stringMatching(/^WordPress at \.: core 6\.8\.2, 2 plugins, 1 theme, front-end libraries: 0 scripts and 3 pages read/),
      reason:
        "wordpress .: core, plugins and themes not checked for vulnerabilities (no WordPress vulnerability feed yet; eol checks core's release)",
    });
    expect(readFileSync(security(repo, 'logs', 'audit.log'), 'utf8')).toContain(
      'wordpress .: core 6.8.2, 2 plugins, 1 theme\n  plugin akismet 5.5 (wp-content/plugins/akismet/akismet.php)\n  plugin hello 1.7.2',
    );
    expect(json(security(repo, 'findings.json')).open).toEqual([
      expect.objectContaining({
        check: 'eol',
        rule: 'eol/wordpress/behind',
        severity: 'medium',
        location: 'wp-includes/version.php:19',
        title: 'WordPress 6.8.2 is behind 6.8.13, the latest 6.8 release',
      }),
    ]);
  });

  it("the images a repository runs: Compose, Kubernetes and Helm, major-only tags, Bitnami's; IDs and lines pinned", async () => {
    const repo = tempRepo({
      'compose.yaml': [
        'services:',
        '  app:',
        '    build: .',
        '    image: shop/app:1.0',
        '  cache:',
        '    image: redis:5 # covers 5.0 only: ended',
        '  sessions:',
        '    image: redis:7 # covers 7.2 and 7.4: supported',
        '  search:',
        '    image: mongo:6 # 6.0, not the rapid 6.3',
      ].join('\n'),
      'deploy/k8s/db.yaml': [
        'apiVersion: apps/v1',
        'kind: StatefulSet',
        'metadata:',
        '  name: db',
        'spec:',
        '  template:',
        '    spec:',
        '      containers:',
        '        - name: postgres',
        '          image: postgres:12-alpine',
      ].join('\n'),
      'charts/api/Chart.yaml': 'apiVersion: v2\nname: api\nversion: 0.1.0\n',
      'charts/api/values.yaml': [
        'image:',
        '  repository: shop/api',
        '  tag: "" # the appVersion',
        'postgresql:',
        '  image:',
        '    registry: docker.io',
        '    repository: bitnami/postgresql',
        '    tag: 13.4.0-debian-11-r0',
      ].join('\n'),
      'charts/api/values-dev.yaml': 'redis:\n  image: redis:6.0\n',
      'charts/api/templates/deployment.yaml':
        'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\nspec:\n  containers:\n    - image: "{{ .Values.image.repository }}:9.6"\n',
      'charts/api/charts/cache/Chart.yaml': 'apiVersion: v2\nname: cache\nversion: 0.1.0\n',
      'charts/api/charts/cache/values.yaml': 'image:\n  repository: redis\n  tag: 5.0.14\n',
      'scanboard.json': config({ checks: ['eol'] }),
      '.gitignore': '/.scanboard/\n',
    });
    write(security(repo, 'eol-catalogue.json'), cachedCatalogue(1));
    fakeTools();
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    const found = (json(security(repo, 'findings.json')).open as SecurityFinding[]).map(
      (f) => `${f.id} ${f.severity} ${f.location} ${f.title}`,
    );
    // not the built service, redis:7 (supported lines), the empty tag, the chart's template
    expect(found.sort()).toEqual([
      'eol-36075a53 high compose.yaml:10 MongoDB Server 6.0 reached its end of life on 2025-07-31',
      'eol-58276c9e medium charts/api/values-dev.yaml:2 Redis 6.0 reached its end of life on 2022-05-31', // a dev file
      'eol-8b337756 high charts/api/values.yaml:8 Debian 11 (Bullseye) reached its end of life on 2026-08-31',
      'eol-bf51bc39 high charts/api/values.yaml:8 PostgreSQL 13 reached its end of life on 2025-11-13',
      'eol-bfb90715 high deploy/k8s/db.yaml:10 PostgreSQL 12 reached its end of life on 2024-11-21',
      'eol-d2611e54 high compose.yaml:6 Redis 5.0 reached its end of life on 2022-04-27',
      'eol-e9f162ae high charts/api/charts/cache/values.yaml:3 Redis 5.0 reached its end of life on 2022-04-27', // the subchart's
    ]);
    expect(json(security(repo, 'checks', 'eol.json')).target).toMatch(/^runtimes, frameworks and images: 8 versions read/);
  });

  it('no catalogue yet: downloaded from endoflife.date and cached; nothing to read: clean, exit 0', async () => {
    const repo = tempRepo({ 'README.md': '# x\n' });
    fakeTools();
    const r = await scan(repo, ['eol']);
    expect(r.code).toBe(0);
    expect(env.fetch().urls).toEqual(['https://endoflife.date/api/v1/products/full']);
    expect(json(security(repo, 'eol-catalogue.json')).products.length).toBeGreaterThan(5);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ eol: clean \(/)]);
    expect(json(security(repo, 'checks', 'eol.json')).target).toMatch(/0 versions read/);
  });

  it('endoflife.date unreachable: an error and exit 2 with no copy; the old copy, said so, with one', async () => {
    const repo = tempRepo({ 'package.json': '{}', '.nvmrc': '16\n' });
    fakeTools();
    env.fetch().eol = 'offline';
    const r = await scan(repo, ['eol']);
    expect(r.code).toBe(2);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✖ eol: error \(endoflife\.date unreachable \(getaddrinfo ENOTFOUND/)]);
    expect(r.out).toMatch(/^ {2}eol {7}error: endoflife\.date unreachable/m);

    write(security(repo, 'eol-catalogue.json'), cachedCatalogue(30));
    env.fetch().eol = 503;
    const stale = await scan(repo, ['eol']);
    expect(stale.code).toBe(1);
    expect(json(security(repo, 'checks', 'eol.json')).target).toMatch(
      /\(endoflife\.date answered 503: using the copy of \d{4}-\d{2}-\d{2}\)$/,
    );
  });
});

describe("audit's front-end libraries", () => {
  it('a copied jQuery and a CDN one: the signatures downloaded and cached, libraries.json, audit findings; exit 1', async () => {
    const repo = tempRepo({
      'wwwroot/lib/jquery/dist/jquery.min.js': '/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */\n',
      'wwwroot/lib/bootstrap/dist/js/bootstrap.min.js': '/*!\n  * Bootstrap v5.3.3 (https://getbootstrap.com/)\n  */\n',
      'Views/Shared/_Layout.cshtml': '<head>\n<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>\n</head>\n',
      'node_modules/jquery/dist/jquery.js': '/*! jQuery v1.4.2 */\n',
      'src/app.js': 'import $ from "jquery";\n',
      '.gitignore': '/.scanboard/\n',
    });
    fakeTools();
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(1);
    // the signatures; KEV and EPSS for the advisories' CVEs, as for the lockfiles'
    expect(butExploit(env.fetch().urls)).toEqual([
      'https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json',
    ]);
    expect(env.fetch().urls).toHaveLength(3);
    expect(json(security(repo, 'libraries-signatures.json')).libraries.jquery).toBeDefined();
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ audit: 4 finding\(s\) \(/)]);
    // no project here: the libraries are the whole audit
    const result = json(security(repo, 'checks', 'audit.json'));
    expect(result).toMatchObject({
      check: 'audit',
      status: 'findings',
      tool: 'retire.js signatures',
      report: '.scanboard/security/libraries.json',
    });
    expect(result.target).toMatch(
      /^front-end libraries: 3 scripts and 1 page read, 2 libraries recognised, retire\.js signatures of \d{4}-\d{2}-\d{2}$/,
    );
    // every library recognised, vulnerable or not; node_modules is audit's
    expect(json(security(repo, 'libraries.json')).found).toEqual([
      expect.objectContaining({
        file: 'Views/Shared/_Layout.cshtml',
        line: 2,
        library: 'jquery',
        version: '3.4.1',
        how: 'URL',
        vulnerabilities: 2,
      }),
      expect.objectContaining({
        file: 'wwwroot/lib/bootstrap/dist/js/bootstrap.min.js',
        library: 'bootstrap',
        version: '5.3.3',
        vulnerabilities: 0,
      }),
      expect.objectContaining({
        file: 'wwwroot/lib/jquery/dist/jquery.min.js',
        library: 'jquery',
        version: '3.4.1',
        how: 'content',
        vulnerabilities: 2,
      }),
    ]);
    const open = json(security(repo, 'findings.json')).open as { check: string; location: string; owasp?: string; rule: string }[];
    expect(open.map((f) => `${f.check} ${f.location} ${f.rule} ${f.owasp}`).sort()).toEqual([
      'audit Views/Shared/_Layout.cshtml:2 GHSA-gxr4-xjj5-5px2 A03:2025',
      'audit Views/Shared/_Layout.cshtml:2 GHSA-jpcq-cgw6-v4j6 A03:2025',
      'audit wwwroot/lib/jquery/dist/jquery.min.js GHSA-gxr4-xjj5-5px2 A03:2025',
      'audit wwwroot/lib/jquery/dist/jquery.min.js GHSA-jpcq-cgw6-v4j6 A03:2025',
    ]);
    expect(readFileSync(security(repo, 'logs', 'audit.log'), 'utf8')).toContain(
      'wwwroot/lib/jquery/dist/jquery.min.js: jquery 3.4.1 (content), 2 known vulnerabilities\n',
    );
    // the next run within the day: the cache, nothing downloaded
    env.fetch().urls.length = 0;
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(butExploit(env.fetch().urls)).toEqual([]);
  });

  it('no script or page to read: no signatures downloaded, nothing to audit: skipped', async () => {
    const repo = tempRepo({ 'README.md': '# x\n', 'docs/guide.md': '# guide\n' });
    fakeTools();
    expect((await scan(repo, ['audit'])).code).toBe(0);
    expect(env.fetch().urls).toEqual([]);
    expect(json(security(repo, 'checks', 'audit.json'))).toMatchObject({ status: 'skipped' });
  });

  it("a WordPress site: its core's bundled libraries left out (core's update is eol's), its themes' and plugins' read", async () => {
    const repo = tempRepo({
      'site/wp-includes/version.php': "<?php\n$wp_version = '6.8.2';\n",
      'site/wp-includes/js/jquery/jquery.min.js': '/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */\n',
      'site/wp-admin/js/vendor/jquery.min.js': '/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */\n',
      'site/wp-content/themes/acme/js/jquery.min.js': '/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */\n',
      '.gitignore': '/.scanboard/\n',
    });
    fakeTools();
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(json(security(repo, 'libraries.json')).found).toEqual([
      expect.objectContaining({ file: 'site/wp-content/themes/acme/js/jquery.min.js', library: 'jquery', version: '3.4.1' }),
    ]);
    // the site's plugins still not checked: said beside the libraries' findings
    expect(json(security(repo, 'checks', 'audit.json'))).toMatchObject({
      status: 'findings',
      reason: expect.stringMatching(/^wordpress site: core, plugins and themes not checked/),
    });
  });

  it("the signatures unreachable and none cached: that part's problem; with nothing else to audit, an error, exit 2", async () => {
    const repo = tempRepo({ 'public/app.js': 'console.log(1);\n' });
    fakeTools();
    env.fetch().libraries = 'offline';
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(2);
    expect(results(r.out)).toEqual([
      expect.stringMatching(/^✖ audit: error \(front-end libraries: raw\.githubusercontent\.com unreachable \(getaddrinfo ENOTFOUND/),
    ]);
  });
});

describe('--data-dir (SCANBOARD_DATA_DIR)', () => {
  it('all output there, nothing in the project', async () => {
    const repo = tempRepo({ 'package.json': '{}' });
    const outside = tempDir();
    fakeTools();
    const r = await scan(repo, ['eol'], { SCANBOARD_DATA_DIR: outside });
    expect(r.code).toBe(0);
    for (const f of ['report.md', 'report.html', 'findings.json', 'findings.sarif', 'eol.json', 'checks/eol.json', 'logs/eol.log'])
      expect(existsSync(join(outside, 'security', f))).toBe(true);
    expect(existsSync(data(repo))).toBe(false);
    expect(r.out).toContain(join(outside, 'security', 'report.html'));
  });
});

describe('image', () => {
  // ---------- Docker Scout alone (imageScanners)
  it('Scout: the image scanned, its CVEs, the SARIF kept, an image older than the last commit said so, exit 1', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ imageScanners: ['scout'] }) });
    fakeTools(...docker({ created: '2020-01-02T03:04:05Z' }));
    const r = await scan(repo, ['image', '--image', 'web:1']);
    expect(r.code).toBe(1);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ image: 2 finding\(s\) \(/)]);
    const [cves] = ran(/^docker scout cves/);
    expect(cves.args).toEqual(['scout', 'cves', 'web:1', '--format', 'sarif', '--output', security(repo, 'scout.sarif')]);
    expect(cves.cwd).toBe(repo);
    // Trivy left out: not run
    expect(ran(/^docker (save|run)/)).toEqual([]);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result).toMatchObject({ status: 'findings', tool: 'Docker Scout 1.28.0', report: '.scanboard/security/scout.sarif' });
    expect(result.reason).toBeUndefined();
    expect(result.target).toMatch(/^image `web:1` built .*, older than the last commit: --build to rebuild it$/);
    const open = json(security(repo, 'findings.json')).open;
    expect(open.map((f: { rule: string }) => f.rule)).toEqual(['CVE-2026-107891', 'CVE-2026-2']);
    expect(open[0]).toMatchObject({ check: 'image', severity: 'high', details: expect.stringMatching(/^found by Docker Scout · /) });
  });

  it('Scout: the image from the config, recent: no note; a SARIF without a run: no version', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], imageScanners: ['scout'], image: { name: 'shop:2' } }) });
    fakeTools(...docker({ sarif: { runs: [] } }));
    const r = await scan(repo, []);
    expect(r.code).toBe(0);
    expect(ran(/^docker scout cves shop:2 /)).toHaveLength(1);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result).toMatchObject({ status: 'clean', tool: 'Docker Scout' });
    expect(result.target).not.toMatch(/older/);
  });

  it('Docker not running: an error when asked for by name (exit 2), skipped when only configured (exit 0)', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'] }) });
    fakeTools();
    const named = await scan(repo, ['image']);
    expect(named.code).toBe(2);
    expect(results(named.out)).toEqual([expect.stringMatching(/^✖ image: error \(Docker is not running\)/)]);

    const configured = await scan(repo, []);
    expect(configured.code).toBe(0);
    expect(results(configured.out)).toEqual([expect.stringMatching(/^✔ image: skipped \(Docker is not running\)/)]);
    expect(json(security(repo, 'checks', 'image.json'))).toMatchObject({ status: 'skipped', reason: 'Docker is not running' });
  });

  it('Scout alone: no image, no plugin, a failed scan, no SARIF written: each an error with its reason', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ imageScanners: ['scout'] }) });
    const name = `${basename(repo).toLowerCase()}:latest`;
    const reason = async (...handlers: Handler[]) => {
      fakeTools(...handlers);
      const r = await scan(repo, ['image']);
      expect(r.code).toBe(2);
      return json(security(repo, 'checks', 'image.json')).reason as string;
    };
    const [version, inspect, plugin] = docker();
    expect(await reason(version)).toBe(`no local image "${name}": build it first (scanboard --build)`);
    expect(
      await reason(
        version,
        inspect,
        tool('docker', { status: 1 }, (a) => a[0] === 'scout'),
      ),
    ).toBe('the docker scout plugin is not installed, and "imageScanners" leaves Trivy out');
    expect(
      await reason(
        version,
        inspect,
        plugin,
        tool('docker', { status: 1, stderr: 'pulling\nunauthorized: log in first\n' }, (a) => a[1] === 'cves'),
      ),
    ).toBe('docker scout failed: pulling / unauthorized: log in first');
    expect(
      await reason(
        version,
        inspect,
        plugin,
        tool('docker', {}, (a) => a[1] === 'cves'),
      ),
    ).toMatch(/^docker scout wrote no report: .*ENOENT/);
  });

  // ---------- Trivy alone
  const trivyTools = (repo: string, o: { save?: Reply; report?: string | null; run?: Reply } = {}): Handler[] => [
    ...docker().slice(0, 2),
    tool(
      'docker',
      (c) => o.save ?? { effect: () => writeFileSync(argAfter(c, '-o'), 'tar') },
      (a) => a[0] === 'save',
    ),
    tool(
      'docker',
      o.run ?? {
        effect: () => {
          if (o.report !== null) writeFileSync(data(repo, 'trivy', 'results.json'), o.report ?? sample('trivy-image.json'));
        },
      },
      (a) => a[0] === 'run',
    ),
  ];

  it('Trivy: the image saved and scanned from the archive, trivy.json kept, the work files removed', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], imageScanners: ['trivy'], image: { name: 'web:1' } }) });
    fakeTools(...trivyTools(repo));
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ image: \d+ finding\(s\)/)]);
    // Scout left out: not even asked whether it's there
    expect(ran(/^docker scout/)).toEqual([]);
    const [save] = ran(/^docker save/);
    expect(save.args).toEqual(['save', '-o', data(repo, 'trivy', 'image.tar'), 'web:1']);
    const [run] = ran(/^docker run/);
    expect(run.args).toContain(`type=bind,source=${data(repo, 'trivy')},target=/work`);
    expect(run.args.slice(-4)).toEqual(['--format', 'json', '--output', '/work/results.json']);
    expect(existsSync(data(repo, 'trivy', 'image.tar'))).toBe(false);
    expect(existsSync(data(repo, 'trivy', 'results.json'))).toBe(false);
    expect(json(security(repo, 'trivy.json')).SchemaVersion).toBe(2);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result).toMatchObject({ tool: 'Trivy 0.76.2', report: '.scanboard/security/trivy.json' });
    expect(result.target).toMatch(/^image `web:1` built .* \(alpine 3\.16\.3, past its end of life\)$/);
    expect(json(security(repo, 'findings.json')).open.every((f: { check: string }) => f.check === 'image')).toBe(true);
  });

  /**
   * today's base as Trivy scans it: busybox fixed, musl still affected, no libcrypto1.1 (the sample's image's); npm's
   * brace-expansion fixed, its tar still affected, node-gyp's and rimraf's copies gone
   */
  const BASE_TRIVY = JSON.stringify({
    SchemaVersion: 2,
    Trivy: { Version: '0.77.0' },
    Metadata: { OS: { Family: 'alpine', Name: '3.16.9' } },
    Results: [
      {
        Target: 'alpine:3.16 (alpine 3.16.9)',
        Class: 'os-pkgs',
        Type: 'alpine',
        Packages: [
          { Name: 'busybox', Version: '1.35.0-r18', SrcName: 'busybox', SrcVersion: '1.35.0-r18' },
          { ID: 'musl@1.2.3-r1', Name: 'musl', Version: '1.2.3-r1', SrcName: 'musl', SrcVersion: '1.2.3-r1' },
        ],
        Vulnerabilities: [
          { VulnerabilityID: 'CVE-2025-26519', PkgID: 'musl@1.2.3-r1', PkgName: 'musl', InstalledVersion: '1.2.3-r1', Severity: 'HIGH' },
        ],
      },
      {
        Target: 'Node.js',
        Class: 'lang-pkgs',
        Type: 'node-pkg',
        Packages: [
          { Name: 'npm', Version: '10.9.4', FilePath: 'usr/local/lib/node_modules/npm/package.json' },
          {
            Name: 'brace-expansion',
            Version: '2.1.5',
            FilePath: 'usr/local/lib/node_modules/npm/node_modules/brace-expansion/package.json',
          },
          { Name: 'tar', Version: '7.5.22', FilePath: 'usr/local/lib/node_modules/npm/node_modules/tar/package.json' },
        ],
        Vulnerabilities: [
          {
            VulnerabilityID: 'CVE-2026-59873',
            PkgName: 'tar',
            PkgPath: 'usr/local/lib/node_modules/npm/node_modules/tar/package.json',
            InstalledVersion: '7.5.22',
            Severity: 'HIGH',
          },
        ],
      },
    ],
  });
  /** Trivy on the image, then on today's base, which is pulled first (`pull`: its reply) */
  const baseTools = (repo: string, pull: Reply = {}): Handler[] => {
    let saved = '';
    return [
      ...docker().slice(0, 2),
      tool('docker', { stdout: 'linux/amd64' }, (a) => a[0] === 'image' && a.some((x) => x.includes('{{.Os}}'))),
      tool('docker', pull, (a) => a[0] === 'pull'),
      tool(
        'docker',
        (c) => ({ effect: () => ((saved = c.args.at(-1)!), writeFileSync(argAfter(c, '-o'), 'tar')) }),
        (a) => a[0] === 'save',
      ),
      tool(
        'docker',
        {
          effect: () =>
            writeFileSync(data(repo, 'trivy', 'results.json'), saved === 'alpine:3.16' ? BASE_TRIVY : sample('trivy-image.json')),
        },
        (a) => a[0] === 'run',
      ),
    ];
  };

  it("today's base: pulled for the image's platform, listed by Trivy; each OS finding sorted, the note at the FROM", async () => {
    const repo = tempRepo({
      'scanboard.json': config({ checks: ['image'], imageScanners: ['trivy'], image: { name: 'web:1' } }),
      Dockerfile: 'FROM alpine:3.16\nRUN apk add --no-cache curl\n',
    });
    fakeTools(...baseTools(repo));
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    expect(ran(/^docker pull/).map((c) => c.args)).toEqual([['pull', '--platform', 'linux/amd64', 'alpine:3.16']]);
    expect(ran(/^docker save/).map((c) => c.args.at(-1))).toEqual(['web:1', 'alpine:3.16']);
    // the database the image's scan just downloaded
    const [image, base] = ran(/^docker run/);
    expect(image.args).not.toContain('--skip-db-update');
    expect(base.args).toContain('--skip-db-update');
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result.target).toMatch(/ \(alpine 3\.16\.3, past its end of life\); base alpine:3\.16 today: alpine 3\.16\.9$/);
    // trivy.json: the image's report only
    expect(json(security(repo, 'trivy.json')).ArtifactName).toBe('web:1');
    const findings = result.findings as SecurityFinding[];
    const of = (name: string) => findings.find((f) => f.package?.name === name)!;
    expect(of('busybox').fix).toMatch(
      /^Cleared by rebuilding on today's alpine:3\.16, which has busybox 1\.35\.0-r18 \(image-[0-9a-f]{8}\)/,
    );
    expect(of('musl').fix).toMatch(
      /^Today's alpine:3\.16 still has musl 1\.2\.3-r1, still affected \(fixed in 1\.2\.3-r4\): upgrade it in Dockerfile/,
    );
    expect(of('libcrypto1.1').fix).toMatch(/^Not from alpine:3\.16: a step of Dockerfile installs it\./);
    // npm's packages by where they are: every brace-expansion copy fixed or gone, tar still affected; the app's keep theirs
    const brace = (version: string) => findings.find((f) => f.package?.name === 'brace-expansion' && f.package.version === version)!;
    expect(brace('2.0.1').fix).toMatch(/^Cleared by rebuilding on today's alpine:3\.16, which has brace-expansion 2\.1\.5 /);
    // node-gyp's and rimraf's copies: inside npm's tree, gone from today's
    expect(brace('1.1.11').fix).toMatch(
      /^Cleared by rebuilding on today's alpine:3\.16, which no longer ships that copy of brace-expansion /,
    );
    expect(brace('1.1.11').package?.paths).toHaveLength(2);
    expect(of('tar').fix).toMatch(
      /^Today's alpine:3\.16 still ships tar 7\.5\.22 \(usr\/local\/lib\/node_modules\/npm\/node_modules\/tar\/package\.json\), still affected/,
    );
    expect(of('express').fix).toMatch(/^Upgrade express to /);
    const note = findings.find((f) => f.rule === 'image/base-refresh')!;
    expect(note).toMatchObject({ severity: 'note', location: 'Dockerfile:1', line: 1 });
    expect(note.title).toMatch(/^alpine:3\.16 has moved on: rebuilding clears \d+ of \d+ vulnerabilities in web:1$/);
    expect(of('busybox').fix).toContain(note.id);
  });

  it("today's base not pulled: said in the target, the findings as they were, no note", async () => {
    const repo = tempRepo({
      'scanboard.json': config({ checks: ['image'], imageScanners: ['trivy'], image: { name: 'web:1' } }),
      Dockerfile: 'FROM alpine:3.16\n',
    });
    fakeTools(...baseTools(repo, { status: 1, stderr: 'pull access denied for alpine' }));
    expect((await scan(repo, [])).code).toBe(1);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result.target).toMatch(/; web:1's base alpine:3\.16 not compared: docker pull failed: pull access denied for alpine$/);
    expect(result.reason).toBeUndefined();
    const findings = result.findings as SecurityFinding[];
    expect(findings.some((f) => f.rule === 'image/base-refresh')).toBe(false);
    expect(findings.every((f) => !f.fix.startsWith('Cleared by'))).toBe(true);
  });

  it('Trivy: a report with no OS and no version: the target as it is, the pinned Trivy version', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], imageScanners: ['trivy'], image: { name: 'web:1' } }) });
    fakeTools(...trivyTools(repo, { report: JSON.stringify({ SchemaVersion: 2, Results: [] }) }));
    const r = await scan(repo, []);
    expect(r.code).toBe(0);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result.status).toBe('clean');
    expect(result.target).toMatch(/^image `web:1` built [^(]*$/);
    expect(result.tool).toMatch(/^Trivy \d+\.\d+\.\d+$/);
  });

  it('Trivy alone: docker save failing, trivy failing, no report, a report that is not one: errors, exit 2', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ imageScanners: ['trivy'], image: { name: 'web:1' } }) });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      const r = await scan(repo, ['image']);
      expect(r.code).toBe(2);
      return json(security(repo, 'checks', 'image.json')).reason as string;
    };
    expect(await reason([])).toBe('Docker is not running');
    expect(await reason(trivyTools(repo, { save: { status: 1, stderr: 'no space left on device' } }))).toBe(
      'docker save failed: no space left on device',
    );
    expect(await reason(trivyTools(repo, { run: { status: 1, stderr: 'FATAL db download failed' } }))).toBe(
      'trivy failed: FATAL db download failed',
    );
    expect(await reason(trivyTools(repo, { report: null }))).toMatch(/^trivy wrote no report: ENOENT/);
    expect(await reason(trivyTools(repo, { report: JSON.stringify({ SchemaVersion: 1 }) }))).toBe('trivy: report schema 1, expected 2');
    expect(existsSync(data(repo, 'trivy', 'image.tar'))).toBe(false);
  });

  // ---------- both, the default
  const both = () => docker({ sarif: JSON.parse(sample('image-scout.sarif')) as ScoutSarif, trivy: sample('image-trivy.json') });

  it("both, at once: one finding per CVE and package whichever found it, both versions named, Trivy's report", async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], image: { name: 'shop:1' } }) });
    fakeTools(...both());
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ image: 6 finding\(s\) \(/)]);
    expect(ran(/^docker scout cves shop:1 /)).toHaveLength(1);
    expect(ran(/^docker run .* image --input/)).toHaveLength(1);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result).toMatchObject({
      status: 'findings',
      tool: 'Docker Scout 1.28.0, Trivy 0.76.2',
      report: '.scanboard/security/trivy.json',
      kevChecked: true,
    });
    expect(result.reason).toBeUndefined();
    expect(result.target).toMatch(/^image `shop:1` built .* \(alpine 3\.21\.3, past its end of life\)$/);
    // both reports kept
    expect(existsSync(security(repo, 'scout.sarif'))).toBe(true);
    expect(existsSync(security(repo, 'trivy.json'))).toBe(true);
    const open = json(security(repo, 'findings.json')).open as { id: string; check: string; details: string; owasp: string }[];
    expect(open.map((f) => f.id).sort()).toEqual(
      ['image-35e2149f', 'image-7b61b437', 'image-8e3059ac', 'image-b13a3707', 'image-b1e5da7d', 'image-fa6858bb'].sort(),
    );
    expect(open.filter((f) => f.details.startsWith('found by Docker Scout and Trivy'))).toHaveLength(4);
    for (const f of open) expect(f).toMatchObject({ check: 'image', owasp: 'A03:2025' });
  });

  it("no Scout plugin: Trivy's findings, a partial result that says so; what only Scout found isn't counted as fixed", async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], image: { name: 'shop:1' } }) });
    fakeTools(...both());
    await scan(repo, []);
    const [version, inspect, , , save, run] = both();
    fakeTools(
      version,
      inspect,
      tool('docker', { status: 1 }, (a) => a[0] === 'scout'),
      save,
      run,
    );
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result).toMatchObject({
      status: 'findings',
      tool: 'Trivy 0.76.2',
      reason:
        'Docker Scout not run: its plugin is not installed ("imageScanners": ["trivy"] leaves it out on purpose): Trivy\'s findings only',
    });
    expect(result.findings).toHaveLength(4);
    expect(result.findings[0].details).toMatch(/^found by Trivy · /);
    // busybox and express, found by Scout alone, aren't "fixed": Scout didn't look
    expect(result.changes.fixed).toBeUndefined();
    expect(r.out).not.toMatch(/fixed/);
  });

  it("one scanner failing: the other's findings and why; both failing: an error naming both", async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], image: { name: 'shop:1' } }) });
    const [version, inspect, plugin, cves, save, run] = both();
    const failedCves = tool('docker', { status: 1, stderr: 'unauthorized: log in first' }, (a) => a[1] === 'cves');
    const failedRun = tool('docker', { status: 1, stderr: 'FATAL db download failed' }, (a) => a[0] === 'run');
    fakeTools(version, inspect, plugin, failedCves, save, run);
    expect((await scan(repo, [])).code).toBe(1);
    expect(json(security(repo, 'checks', 'image.json'))).toMatchObject({
      status: 'findings',
      reason: "docker scout failed: unauthorized: log in first: Trivy's findings only",
    });
    fakeTools(version, inspect, plugin, cves, save, failedRun);
    expect((await scan(repo, [])).code).toBe(1);
    expect(json(security(repo, 'checks', 'image.json'))).toMatchObject({
      status: 'findings',
      tool: 'Docker Scout 1.28.0',
      report: '.scanboard/security/scout.sarif',
      reason: "trivy failed: FATAL db download failed: Docker Scout's findings only",
    });
    fakeTools(version, inspect, plugin, failedCves, save, failedRun);
    expect((await scan(repo, ['image'])).code).toBe(2);
    expect(json(security(repo, 'checks', 'image.json'))).toMatchObject({
      status: 'error',
      reason: 'docker scout failed: unauthorized: log in first; trivy failed: FATAL db download failed',
    });
  });
});

describe('iac', () => {
  it('trivy config on the repository, read-only, no network, built-in checks; what git ignores skipped; iac.json kept', async () => {
    const repo = tempRepo({
      'scanboard.json': config({ checks: ['iac'] }),
      '.gitignore': 'dist/\n.env.local\n',
      Dockerfile: 'FROM node:24\n',
    });
    write(join(repo, 'dist', 'Dockerfile'), 'FROM x\n');
    write(join(repo, '.env.local'), 'A=1\n');
    fakeTools(docker()[0], iacWrites(repo, sample('trivy-config.json')));
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ iac: 8 finding\(s\)/)]);
    const [run] = ran(/^docker run/);
    expect(run.args.slice(0, 12)).toEqual([
      'run',
      '--rm',
      '--network',
      'none',
      '--mount',
      `type=bind,source=${repo},target=/src,readonly`,
      // .git hidden: no git status over the whole tree, no branch or author in the report
      '--mount',
      'type=tmpfs,destination=/src/.git',
      '--mount',
      `type=bind,source=${data(repo, 'iac')},target=/work`,
      // scanboard's Compose checks, from the package
      '--mount',
      `type=bind,source=${join(import.meta.dirname, '..', 'rules')},target=/rules,readonly`,
    ]);
    expect(run.args[12]).toMatch(/^aquasec\/trivy:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$/);
    expect(run.args).toContain('--skip-check-update');
    const after = (flag: string) => run.args.filter((_, i) => run.args[i - 1] === flag);
    expect(after('--misconfig-scanners')[0]).toMatch(/^azure-arm,.*,kubernetes,.*,yaml$/);
    expect(after('--config-check')).toEqual(['/rules/compose']);
    expect(after('--check-namespaces')).toEqual(['scanboard']);
    expect(after('--config-file-schemas')).toEqual(['/rules/schemas/compose.json']);
    // the data folder: git-ignored here too (tempRepo), named once
    expect(after('--skip-dirs')).toEqual(['.git', '.scanboard', 'dist']);
    expect(after('--skip-files')).toEqual(['.env.local', '**/*.fixture']);
    expect(run.args.slice(-5)).toEqual(['--format', 'json', '--output', '/work/results.json', '/src']);
    expect(existsSync(data(repo, 'iac', 'results.json'))).toBe(false);
    expect(json(security(repo, 'iac.json')).SchemaVersion).toBe(2);
    const result = json(security(repo, 'checks', 'iac.json'));
    expect(result).toMatchObject({
      status: 'findings',
      tool: 'Trivy 0.76.2',
      report: '.scanboard/security/iac.json',
      target: "infrastructure as code: Dockerfile, Kubernetes, Terraform, with Trivy's built-in checks",
    });
    const open = json(security(repo, 'findings.json')).open as { check: string; area: string; owasp: string; rule: string }[];
    expect(open).toHaveLength(8);
    expect(open.every((f) => f.check === 'iac' && f.area === 'config' && f.owasp === 'A02:2025')).toBe(true);
    // most urgent first: the high ones
    expect(open.slice(0, 3).map((f) => f.rule)).toEqual(['KSV-0017', 'DS-0002', 'AWS-0107']);
  });

  it('nothing to read: clean, the kinds it looks for in the target', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['iac'] }) });
    fakeTools(docker()[0], iacWrites(repo, JSON.stringify({ SchemaVersion: 2, Results: [] })));
    expect((await scan(repo, [])).code).toBe(0);
    expect(json(security(repo, 'checks', 'iac.json'))).toMatchObject({
      status: 'clean',
      target:
        'infrastructure as code: none found (Dockerfile, Kubernetes, Helm, Terraform, Terraform plan, CloudFormation, Azure ARM, Ansible, Compose)',
    });
  });

  it('Docker not running: skipped when configured, an error by name; trivy failing, no report, not a report: errors', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['iac'] }) });
    fakeTools();
    expect((await scan(repo, [])).code).toBe(0);
    expect(json(security(repo, 'checks', 'iac.json'))).toMatchObject({ status: 'skipped', reason: 'Docker is not running' });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      const r = await scan(repo, ['iac']);
      expect(r.code).toBe(2);
      return json(security(repo, 'checks', 'iac.json')).reason as string;
    };
    expect(await reason([])).toBe('Docker is not running');
    expect(await reason([docker()[0], iacWrites(repo, null, { status: 1, stderr: 'FATAL unable to scan' })])).toBe(
      'trivy config failed: FATAL unable to scan',
    );
    expect(await reason([docker()[0], iacWrites(repo, null)])).toMatch(/^trivy config wrote no report: ENOENT/);
    expect(await reason([docker()[0], iacWrites(repo, JSON.stringify({ SchemaVersion: 1 }))])).toBe(
      'trivy config: report schema 1, expected 2',
    );
  });
});

describe('secrets', () => {
  it('gitleaks run on the repository and the image: the leaks, an own secret to rotate, exit 1', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['secrets'], image: { name: 'web:1' } }) });
    fakeTools(
      scanner('gitleaks', {
        status: 1,
        effect: () => write(data(repo, 'gitleaks', 'results.json'), JSON.stringify(gitleaksResults('web:1'))),
      }),
    );
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    const [gitleaks] = ran(/gitleaks\.m[jt]s/);
    expect(gitleaks.cmd).toBe(process.execPath);
    expect(gitleaks.args.slice(-2)).toEqual(['--image', 'web:1']);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ secrets: 2 finding\(s\)/)]);
    const result = json(security(repo, 'checks', 'secrets.json'));
    expect(result).toMatchObject({
      target: 'git history, tree, image (skipped: no local image)',
      tool: 'gitleaks 8.30.1',
      report: '.scanboard/gitleaks/report.md',
    });
    expect(r.out).toMatch(/🔑 Secrets to rotate: see the report\./);
    expect(r.out).toMatch(/secrets-[0-9a-f]{8} {2}critical/);
  });

  it('gitleaks failing, or writing nothing: an error', async () => {
    const repo = tempRepo({});
    fakeTools(scanner('gitleaks', { status: 3 }));
    const failed = await scan(repo, ['secrets', '--image', 'web:1']);
    expect(failed.code).toBe(2);
    expect(results(failed.out)).toEqual([expect.stringMatching(/^✖ secrets: error \(the gitleaks scan exited with 3\)/)]);

    fakeTools(scanner('gitleaks', notStarting));
    await scan(repo, ['secrets', '--image', 'web:1']);
    expect(json(security(repo, 'checks', 'secrets.json')).reason).toBe("the gitleaks scan didn't start: spawn node EMFILE");

    // results an earlier run left, a moment ago: not taken for this run's
    write(data(repo, 'gitleaks', 'results.json'), JSON.stringify({ gitleaks: '8.30.1', scans: [] }));
    fakeTools(scanner('gitleaks', { status: 0, stdout: 'scanning…\ndone\n' }));
    const none = await scan(repo, ['secrets', '--image', 'web:1']);
    expect(none.code).toBe(2);
    expect(json(security(repo, 'checks', 'secrets.json')).reason).toBe('gitleaks wrote no results');
    // the check's own log, its last lines under the error
    expect(readFileSync(security(repo, 'logs', 'secrets.log'), 'utf8')).toBe('scanning…\ndone\n');
    expect(none.out).toMatch(/✖ secrets: error .*\n {4}scanning…\n {4}done\n/);
  });
});

describe('semgrep', () => {
  it('the results with their notes: signed in, Pro-only rules, files not fully analyzed', async () => {
    const repo = tempRepo({ 'src/app.js': 'x\n' });
    const r1 = semgrepResults([semgrepResult('aaaa0000'), semgrepResult('bbbb1111', { severity: 'ERROR', line: 9 })], {
      signedIn: true,
      proOnlyRules: ['a', 'b'],
      errorFiles: 3,
    });
    fakeTools(semgrepWrites(repo, r1));
    const r = await scan(repo, ['semgrep']);
    expect(r.code).toBe(1);
    const [semgrep] = ran(/semgrep\.m[jt]s/);
    expect(semgrep.args.at(-1)).toMatch(/semgrep\.m[jt]s$/);
    expect(json(security(repo, 'checks', 'semgrep.json'))).toMatchObject({
      status: 'findings',
      target: 'p/default p/dockerfile on 12 files (signed in, 2 rule(s) not run: Pro engine only, 3 file(s) not fully analyzed)',
      tool: 'Semgrep 1.186.0',
      report: '.scanboard/semgrep/results.sarif',
    });
    // most urgent first
    expect(json(security(repo, 'findings.json')).open.map((f: { severity: string }) => f.severity)).toEqual(['high', 'medium']);
  });

  it('Docker not running (exit 2 of the scanner): skipped when configured; another exit, no results: errors', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['semgrep'] }) });
    fakeTools(scanner('semgrep', { status: 2 }));
    const skipped = await scan(repo, []);
    expect(skipped.code).toBe(0);
    expect(json(security(repo, 'checks', 'semgrep.json'))).toMatchObject({ status: 'skipped', reason: 'Docker is not running' });

    fakeTools(scanner('semgrep', { status: 4 }));
    expect((await scan(repo, [])).code).toBe(2);
    expect(json(security(repo, 'checks', 'semgrep.json')).reason).toBe('the Semgrep scan exited with 4');

    fakeTools(scanner('semgrep', notStarting));
    expect((await scan(repo, [])).code).toBe(2);
    expect(json(security(repo, 'checks', 'semgrep.json')).reason).toBe("the Semgrep scan didn't start: spawn node EMFILE");

    // results an earlier run left, a moment ago: not taken for this run's
    write(data(repo, 'semgrep', 'results.json'), JSON.stringify(semgrepResults([])));
    fakeTools(scanner('semgrep', { status: 0 }));
    expect((await scan(repo, [])).code).toBe(2);
    expect(json(security(repo, 'checks', 'semgrep.json')).reason).toBe('Semgrep wrote no results');
  });
});

describe('sonarqube', () => {
  it('asked for by name: its findings in a quality section of their own, not in the exit code', async () => {
    const repo = tempRepo({ 'src/app.ts': 'x\n' });
    fakeTools(sonarWrites(repo, sonarResults()));
    const r = await scan(repo, ['sonarqube']);
    expect(r.code).toBe(0); // a quality finding never fails the run
    expect(ran(/sonarqube\.m[jt]s/)).toHaveLength(1);
    expect(json(security(repo, 'checks', 'sonarqube.json'))).toMatchObject({
      status: 'findings',
      target: '8201 lines of code (ts, web)',
      tool: 'SonarQube 26.12.0.136340',
      report: '.scanboard/sonarqube/results.json',
      quality: { measures: { ncloc: 8201 }, mostComplex: [{ file: 'src/app.ts', value: 42 }] },
    });
    const findings = json(security(repo, 'findings.json'));
    expect(findings.open).toEqual([]);
    expect(findings.quality).toMatchObject([{ check: 'sonarqube', severity: 'high', area: 'app', rule: 'typescript:S2871' }]);
    expect(findings.checks.find((c: { check: string }) => c.check === 'sonarqube')).toMatchObject({
      quality: { measures: { ratings: { reliability: 'D' } } },
    });
    const md = readFileSync(security(repo, 'report.md'), 'utf8');
    expect(md).toMatch(new RegExp(`\\| ${CHECK_NAMES.sonarqube.label} \\| 8201 lines of code \\(ts, web\\) \\|`));
    expect(md).toContain('## Open findings (0)');
    expect(md).toMatch(
      /## Code quality[\s\S]*\| Reliability rating \| D \|[\s\S]*\| \[src\/app\.ts\]\(\.\.\/\.\.\/src\/app\.ts\) \| 42 \|/,
    );
    expect(md).toContain('### Open quality findings (1)');
    const html = readFileSync(security(repo, 'report.html'), 'utf8');
    expect(html).toMatch(/<h2>Code quality<\/h2>[\s\S]*data-board="quality"[\s\S]*id="sonarqube-[0-9a-f]{8}"/);
    expect(html).toMatch(/<div class="tile sev-high"><span class="n">0<\/span>/); // the tiles: security only
    const sarif = json(security(repo, 'findings.sarif'));
    expect(sarif.runs.map((x: { tool: { driver: { name: string; version?: string } } }) => x.tool.driver)).toMatchObject([
      { name: 'scanboard' },
      { name: CHECK_NAMES.sonarqube.tool, version: '26.12.0.136340' },
    ]);
    expect(sarif.runs[0].results).toEqual([]);
    expect(r.out).toMatch(/^Open findings: 0$/m);
    expect(r.out).toMatch(/^Code quality findings: 1 \(in the report's Code quality section; not counted for the exit code\)$/m);
    // the summary's column of names, as wide as sonarqube
    expect(r.out).toMatch(/^ {2}audit {5}not run yet$/m);
    expect(r.out).toMatch(/^ {2}sonarqube 1 finding\(s\)$/m);
  });

  it("the notes: issues past the API's limit, what wasn't analyzed and why; clean", async () => {
    const repo = tempRepo({ 'src/app.ts': 'x\n' });
    fakeTools(
      sonarWrites(
        repo,
        sonarResults({
          issues: [],
          notRead: 0,
          notAnalyzed: ["C# and VB.NET: the .NET SDK isn't installed", "C# and VB.NET of dotnet x.sln: it didn't build"],
          measures: { ratings: {}, languages: {} },
        }),
        0,
      ),
    );
    expect((await scan(repo, ['sonarqube'])).code).toBe(0);
    expect(json(security(repo, 'checks', 'sonarqube.json'))).toMatchObject({
      status: 'clean',
      target: "0 lines of code; not analyzed: C# and VB.NET: the .NET SDK isn't installed; C# and VB.NET of dotnet x.sln: it didn't build",
    });
    fakeTools(sonarWrites(repo, sonarResults({ notRead: 250 })));
    await scan(repo, ['sonarqube']);
    expect(json(security(repo, 'checks', 'sonarqube.json')).target).toBe(
      "8201 lines of code (ts, web); 250 more issue(s) SonarQube's API doesn't hand out",
    );
  });

  it('Docker not running: skipped when configured, an error when asked for; another exit, no results: errors', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['sonarqube'] }) });
    fakeTools(scanner('sonarqube', { status: 2 }));
    expect((await scan(repo, [])).code).toBe(0);
    expect(json(security(repo, 'checks', 'sonarqube.json'))).toMatchObject({ status: 'skipped', reason: 'Docker is not running' });
    expect((await scan(repo, ['sonarqube'])).code).toBe(2);
    expect(json(security(repo, 'checks', 'sonarqube.json')).status).toBe('error');

    fakeTools(scanner('sonarqube', { status: 3 }));
    expect((await scan(repo, [])).code).toBe(2);
    expect(json(security(repo, 'checks', 'sonarqube.json')).reason).toBe('the SonarQube scan exited with 3');

    fakeTools(scanner('sonarqube', { status: 0 }));
    expect((await scan(repo, [])).code).toBe(2);
    expect(json(security(repo, 'checks', 'sonarqube.json')).reason).toBe('SonarQube wrote no results');
  });
});

describe('codeql', () => {
  const writesSarif = (repo: string, languages: string[], o: { pack?: object; status?: number } = {}): Handler =>
    scanner('codeql', {
      status: o.status ?? 1,
      effect: () => {
        for (const l of languages) {
          write(data(repo, 'codeql', l, 'results.sarif'), codeqlSarif({ version: '2.23.0', extracted: 2, file: `src/${l}.x` }));
          if (o.pack) write(data(repo, 'codeql', l, 'query-pack.json'), JSON.stringify(o.pack));
        }
      },
    });

  it('a node project: the findings, the files extracted, the query pack and when it was checked', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'src/app.js': 'const a = 1;\nres.send(req.query.x);\n' });
    fakeTools(writesSarif(repo, ['javascript'], { pack: { version: '1.6.0', checkedAt: Date.now() - 86_400_000 } }));
    const r = await scan(repo, ['codeql']);
    expect(r.code).toBe(1);
    const [codeql] = ran(/codeql\.m[jt]s/);
    expect(codeql.args.slice(-2)).toEqual(['--report', 'md,html']);
    const result = json(security(repo, 'checks', 'codeql.json'));
    expect(result).toMatchObject({ status: 'findings', tool: 'CodeQL 2.23.0', report: '.scanboard/codeql/results.md' });
    expect(result.target).toMatch(
      /^the sources, security-extended queries, 2 files, query pack 1\.6\.0, checked for updates \d{2}\/\d{2}\/\d{4}$/,
    );
    expect(json(security(repo, 'findings.json')).open).toEqual([
      expect.objectContaining({ check: 'codeql', rule: 'js/reflected-xss', severity: 'medium' }),
    ]);
  });

  it('a query pack not checked for long, or never: said so', async () => {
    const repo = tempRepo({ 'package.json': '{}' });
    fakeTools(writesSarif(repo, ['javascript'], { pack: { version: '1.6.0', checkedAt: Date.now() - 30 * 86_400_000 } }));
    await scan(repo, ['codeql']);
    expect(json(security(repo, 'checks', 'codeql.json')).target).toMatch(/⚠️ not checked for over 14 days: the next scan tries again$/);

    fakeTools(writesSarif(repo, ['javascript'], { pack: { version: '1.6.0' } }));
    await scan(repo, ['codeql']);
    expect(json(security(repo, 'checks', 'codeql.json')).target).toMatch(/query pack 1\.6\.0 ⚠️ not checked for over 14 days/);

    fakeTools(writesSarif(repo, ['javascript'], { pack: {} }));
    await scan(repo, ['codeql']);
    expect(json(security(repo, 'checks', 'codeql.json')).target).toBe('the sources, security-extended queries, 2 files');
  });

  it('node, python and php: each language, PHP left to Semgrep; a language without results: an error', async () => {
    const repo = tempRepo({
      'scanboard.json': config({
        projects: [
          { type: 'node', path: 'web' },
          { type: 'python', path: 'py' },
          { type: 'php', path: 'php' },
        ],
      }),
    });
    fakeTools(writesSarif(repo, ['javascript', 'python']));
    const r = await scan(repo, ['codeql']);
    expect(r.code).toBe(1);
    expect(json(security(repo, 'checks', 'codeql.json')).target).toBe(
      'the sources, security-extended queries: JavaScript/TypeScript (2 files); Python (2 files); CodeQL has no PHP analysis: the php projects are covered by Semgrep (p/php)',
    );

    // Python's results.sarif, left by the run a moment ago, isn't taken for this run's
    fakeTools(writesSarif(repo, ['javascript']));
    const missing = await scan(repo, ['codeql']);
    expect(missing.code).toBe(2);
    expect(json(security(repo, 'checks', 'codeql.json')).reason).toBe('CodeQL wrote no results for Python');
  });

  it("GitHub Actions workflows: a language beside the projects'; not analyzed: the others' findings, and why (a partial result)", async () => {
    const repo = tempRepo({ 'package.json': '{}', 'src/app.js': 'x\n', '.github/workflows/ci.yml': 'on: push\n' });
    const both: Handler = scanner('codeql', {
      status: 1,
      effect: () => {
        write(data(repo, 'codeql', 'javascript', 'results.sarif'), codeqlSarif({ version: '2.27.6', extracted: 2, file: 'src/app.js' }));
        write(
          data(repo, 'codeql', 'actions', 'results.sarif'),
          codeqlSarif({ rule: 'actions/code-injection/critical', file: '.github/workflows/ci.yml', extracted: 1 }),
        );
      },
    });
    fakeTools(both);
    const r = await scan(repo, ['codeql']);
    expect(r.code).toBe(1);
    const result = json(security(repo, 'checks', 'codeql.json'));
    expect(result.target).toBe('the sources, security-extended queries: JavaScript/TypeScript (2 files); GitHub Actions (1 files)');
    expect(result.reason).toBeUndefined();
    const open = json(security(repo, 'findings.json')).open as { rule: string; area: string; location: string }[];
    expect(open.map((f) => [f.rule, f.area])).toEqual([
      ['js/reflected-xss', 'app'],
      ['actions/code-injection/critical', 'config'],
    ]);
    expect(open[1].location).toMatch(/^\.github\/workflows\/ci\.yml:/);

    // the workflows' scan failed (codeql.mts goes on without them): JavaScript's results, the workflows' finding not called fixed
    fakeTools(writesSarif(repo, ['javascript']));
    const partial = await scan(repo, ['codeql']);
    expect(partial.code).toBe(1);
    const after = json(security(repo, 'checks', 'codeql.json'));
    expect(after.status).toBe('findings');
    expect(after.reason).toMatch(/^GitHub Actions not analyzed: CodeQL couldn't build or query its database \(see the log/);
    expect(after.target).toBe('the sources, security-extended queries: JavaScript/TypeScript (2 files)');
    expect(after.changes?.fixed).toBeUndefined();
    expect(results(partial.out)).toEqual([expect.stringMatching(/^✔ codeql: 1 finding\(s\), 1 new \(GitHub Actions not analyzed: /)]);

    // a project's language without results is still an error
    fakeTools(
      scanner('codeql', {
        status: 0,
        effect: () => write(data(repo, 'codeql', 'actions', 'results.sarif'), codeqlSarif({ extracted: 1 })),
      }),
    );
    const missing = await scan(repo, ['codeql']);
    expect(missing.code).toBe(2);
    expect(json(security(repo, 'checks', 'codeql.json')).reason).toBe('CodeQL wrote no results for JavaScript/TypeScript');
  });

  it('only php projects, with workflows: CodeQL analyzes the workflows; their scan failing is an error', async () => {
    const repo = tempRepo({
      'scanboard.json': config({ checks: ['codeql'], projects: [{ type: 'php', path: '.' }] }),
      '.github/workflows/ci.yml': 'on: push\n',
    });
    fakeTools(writesSarif(repo, ['actions'], { status: 0 }));
    const r = await scan(repo, []);
    expect(json(security(repo, 'checks', 'codeql.json')).target).toBe(
      'the sources, security-extended queries, 2 files; CodeQL has no PHP analysis: the php projects are covered by Semgrep (p/php)',
    );
    expect(r.code).toBe(1);
    fakeTools(scanner('codeql', { status: 0 }));
    expect((await scan(repo, [])).code).toBe(2);
    expect(json(security(repo, 'checks', 'codeql.json')).reason).toBe('CodeQL wrote no results for GitHub Actions');
  });

  it('nothing CodeQL analyzes: skipped when configured, an error by name; its CLI missing; another exit', async () => {
    const php = tempRepo({ 'scanboard.json': config({ checks: ['codeql'], projects: [{ type: 'php', path: '.' }] }) });
    fakeTools();
    expect((await scan(php, [])).code).toBe(0);
    expect(json(security(php, 'checks', 'codeql.json'))).toMatchObject({
      status: 'skipped',
      reason: 'CodeQL has no PHP analysis: the php projects are covered by Semgrep (p/php)',
    });

    const repo = tempRepo({ 'package.json': '{}' });
    fakeTools(scanner('codeql', { status: 2 }));
    expect((await scan(repo, ['codeql'])).code).toBe(2);
    expect(json(security(repo, 'checks', 'codeql.json'))).toMatchObject({
      status: 'error',
      reason: 'CodeQL CLI missing, or another scan running (see its log)',
    });
    fakeTools(scanner('codeql', { status: 3 }));
    await scan(repo, ['codeql']);
    expect(json(security(repo, 'checks', 'codeql.json')).reason).toBe('the CodeQL scan exited with 3');
    fakeTools(scanner('codeql', notStarting));
    await scan(repo, ['codeql']);
    expect(json(security(repo, 'checks', 'codeql.json')).reason).toBe("the CodeQL scan didn't start: spawn node EMFILE");
  });
});

describe('--build', () => {
  it('the image built first, with image.* from the config; the image check waits for it', async () => {
    const repo = tempRepo({
      'scanboard.json': config({ image: { context: 'app', dockerfile: 'Dockerfile.prod', buildArgs: ['--build-arg', 'X=1'] } }),
    });
    const name = `${basename(repo).toLowerCase()}:latest`;
    fakeTools(
      tool('docker', { stdout: '#1 building\n#2 done\n' }, (a) => a[0] === 'build'),
      ...docker(),
    );
    const r = await scan(repo, ['--build', 'image']);
    expect(r.code).toBe(1);
    const [build] = ran(/^docker build/);
    expect(build.args).toEqual(['build', '--pull', '-t', name, '-f', 'Dockerfile.prod', '--build-arg', 'X=1', 'app']);
    expect(calls().indexOf(build)).toBeLessThan(calls().indexOf(ran(/^docker scout cves/)[0]));
    expect(calls().indexOf(build)).toBeLessThan(calls().indexOf(ran(/^docker save/)[0]));
    expect(ran(/^docker scout cves/)[0].args[2]).toBe(name);
    expect(ran(/^docker save/)[0].args.at(-1)).toBe(name);
    expect(r.out).toMatch(/\] ▶ image build: docker build --pull -t .* · log \.scanboard\/security\/logs\/build\.log\n/);
    expect(r.out).toMatch(/\] ✔ image build \(/);
    expect(readFileSync(security(repo, 'logs', 'build.log'), 'utf8')).toBe('#1 building\n#2 done\n');
  });

  it('a failed build: its log, exit 2, the image check on the image there (the legacy tag) or the one given', async () => {
    const repo = tempRepo({});
    const folder = basename(repo).toLowerCase();
    const failing = tool('docker', { status: 1, stdout: '#1 load\nERROR: failed to solve: not found\n' }, (a) => a[0] === 'build');
    const legacy = tool('docker', { stdout: 'sha256:1' }, (a) => a[0] === 'image' && a[2] === `${folder}:local` && a.includes('{{.Id}}'));
    fakeTools(failing, legacy, ...docker());
    const r = await scan(repo, ['--build', 'image']);
    expect(r.code).toBe(2);
    expect(r.out).toMatch(
      /✖ image build failed \(exit 1\): the image check and the image secret scan use the previous image, if any\n {4}#1 load\n {4}ERROR: failed to solve: not found\n/,
    );
    expect(ran(/^docker scout cves/)[0].args[2]).toBe(`${folder}:local`);

    fakeTools(failing, ...docker());
    expect((await scan(repo, ['--build', '--image', 'given:3', 'image'])).code).toBe(2);
    expect(ran(/^docker scout cves/)[0].args[2]).toBe('given:3');
  });

  it('no check that reads the image: nothing built', async () => {
    const repo = tempRepo({});
    fakeTools();
    const r = await scan(repo, ['--build', 'eol']);
    expect(r.code).toBe(0);
    expect(ran(/^docker/)).toEqual([]);
  });
});

describe('--open', () => {
  const opener = /^(explorer|open|xdg-open) /;
  it("the assessment and the report opened in the browser, the report last; an opener that doesn't start: open them yourself", async () => {
    const repo = tempRepo({});
    fakeTools(tool('explorer', {}), tool('open', {}), tool('xdg-open', {}));
    const r = await scan(repo, ['--report-only', '--open']);
    expect(r.code).toBe(0);
    expect(ran(opener).map((c) => c.args)).toEqual([[security(repo, 'assessment.html')], [security(repo, 'report.html')]]);
    expect(r.out).not.toMatch(/--open opens it|Couldn't open/);
    expect(r.out).toContain(`${security(repo, 'assessment.html')}   (the assessment for stakeholders; also assessment.md)`);

    fakeTools();
    const failed = await scan(repo, ['--report-only', '--open']);
    expect(failed.code).toBe(0);
    expect(failed.out).toContain(`Couldn't open the browser: open ${security(repo, 'assessment.html')} yourself.`);
    expect(failed.out).toContain(`Couldn't open the browser: open ${security(repo, 'report.html')} yourself.`);
  });

  it("each platform's opener: open on macOS, xdg-open on Linux, explorer.exe on Windows", async () => {
    const repo = tempRepo({});
    const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
    const opened: string[] = [];
    try {
      for (const p of ['darwin', 'linux', 'win32']) {
        Object.defineProperty(process, 'platform', { ...platform, value: p });
        fakeTools(tool('explorer', {}), tool('open', {}), tool('xdg-open', {}));
        await scan(repo, ['--report-only', '--open']);
        opened.push(...ran(opener).map((c) => basename(c.cmd)));
      }
    } finally {
      Object.defineProperty(process, 'platform', platform);
    }
    expect(opened).toEqual(['open', 'open', 'xdg-open', 'xdg-open', 'explorer.exe', 'explorer.exe']);
  });
});

describe('the assessment, at the end of a run', () => {
  it('from the findings.json just written: the document and its VDR; --report-only writes them again', async () => {
    const repo = tempRepo({});
    fakeTools(...docker());
    const r = await scan(repo, ['image', '--image', 'web:1']);
    expect(r.code).toBe(1);
    const page = readFileSync(security(repo, 'assessment.html'), 'utf8');
    expect(page).toMatch(/<dt>Container image<\/dt>\s*<dd><code>web:1<\/code><\/dd>/);
    expect(page).toContain('CVE-2026-107891');
    expect(readFileSync(security(repo, 'assessment.md'), 'utf8')).toContain('CVE-2026-107891');
    const vdr = json(security(repo, 'assessment.cdx.json'));
    expect(vdr).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6' });
    expect(vdr.vulnerabilities.map((v: { id: string }) => v.id)).toEqual(['CVE-2026-107891', 'CVE-2026-2']);
    expect(vdr.vulnerabilities.map((v: { analysis: { state: string } }) => v.analysis.state)).toEqual(['in_triage', 'in_triage']);
    // the results it's from: the findings.json of this run
    const results = (v: { metadata: { component: { properties: { name: string; value: string }[] } } }) =>
      v.metadata.component.properties.find((p) => p.name === 'scanboard:results')?.value;
    expect(results(vdr)).toBe(json(security(repo, 'findings.json')).generatedAt);

    // a suppression, then --report-only: in the assessment too, with no `scanboard assessment` in between
    const [first] = json(security(repo, 'findings.json')).open.map((f: { id: string }) => f.id);
    writeFileSync(join(repo, 'scanboard.json'), JSON.stringify({ suppressions: [{ id: first, reason: 'musl is not reachable here' }] }));
    fakeTools();
    const again = await scan(repo, ['--report-only']);
    expect(again.code).toBe(1);
    const after = json(security(repo, 'assessment.cdx.json'));
    expect(after.vulnerabilities.map((v: { analysis: object }) => v.analysis)).toEqual([
      { state: 'in_triage' },
      { response: ['will_not_fix'], detail: 'Accepted: musl is not reachable here' },
    ]);
    expect(after.serialNumber).not.toBe(vdr.serialNumber);
    expect(results(after)).toBe(json(security(repo, 'findings.json')).generatedAt);
    expect(readFileSync(security(repo, 'assessment.html'), 'utf8')).toContain('musl is not reachable here');
  });

  it("an assessment that can't be written: exit 2, the reports there", async () => {
    const repo = tempRepo({});
    // a folder where assessment.html goes
    mkdirSync(security(repo, 'assessment.html'), { recursive: true });
    fakeTools();
    const r = await scan(repo, ['--report-only']);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/^The assessment can't be written: /);
    for (const f of ['report.md', 'report.html', 'findings.json', 'findings.sarif']) expect(existsSync(security(repo, f))).toBe(true);
  });
});

describe('every check at once', () => {
  it('the default checks side by side, each with its log, the summary of all, uncommitted changes noted', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n", '.nvmrc': '16\n', 'src/app.js': 'x\n' });
    writeFileSync(join(repo, 'src', 'new.js'), 'y\n'); // not committed
    write(security(repo, 'eol-catalogue.json'), cachedCatalogue());
    const gitleaksNone = JSON.stringify({ gitleaks: '8.30.1', image: 'x', scans: [] });
    fakeTools(
      tool('pnpm', { stdout: JSON.stringify({ advisories: {}, metadata: { vulnerabilities: {} } }) }, (a) => a[0] === 'audit'),
      tool('pnpm', { stdout: '10.12.1' }, (a) => a[0] === '--version'),
      ...docker(),
      iacWrites(repo, JSON.stringify({ SchemaVersion: 2, Results: [] })),
      scanner('gitleaks', { status: 0, effect: () => write(data(repo, 'gitleaks', 'results.json'), gitleaksNone) }),
      semgrepWrites(repo, semgrepResults([semgrepResult('aaaa0000')])),
      scanner('codeql', { status: 0, effect: () => write(data(repo, 'codeql', 'javascript', 'results.sarif'), codeqlSarif()) }),
      sonarWrites(repo, sonarResults()),
    );
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(
      /Security checks: audit, eol, image, secrets, iac, semgrep, codeql, sonarqube, in parallel · main at [0-9a-f]+ \+ uncommitted changes\n/,
    );
    expect(results(r.out).map((l) => l.replace(/ \(\d.*$/, ''))).toEqual(
      expect.arrayContaining([
        '✔ audit: clean',
        '✔ eol: 1 finding(s)',
        '✔ image: 2 finding(s)',
        '✔ secrets: clean',
        '✔ iac: clean',
        '✔ semgrep: 1 finding(s)',
        '✔ codeql: 1 finding(s)',
        '✔ sonarqube: 1 finding(s)',
      ]),
    );
    expect(r.out).toMatch(
      /Checks:\n {2}audit {5}clean\n {2}eol {7}1 finding\(s\)\n {2}image {5}2 finding\(s\)\n {2}secrets {3}clean\n {2}iac {7}clean\n {2}semgrep {3}1 finding\(s\)\n {2}codeql {4}1 finding\(s\)\n {2}sonarqube 1 finding\(s\)\n/,
    );
    expect(r.out).toMatch(/Open findings: 5\n/); // SonarQube's reliability finding is a quality one
    // each security finding with its OWASP Top 10:2025 category: the image's and the runtime's are components
    const open = json(security(repo, 'findings.json')).open as { check: string; owasp?: string }[];
    expect(open.filter((f) => f.check === 'image' || f.check === 'eol').map((f) => f.owasp)).toEqual(['A03:2025', 'A03:2025', 'A03:2025']);
    for (const c of ['audit', 'eol', 'image', 'secrets', 'iac', 'semgrep', 'codeql', 'sonarqube']) {
      expect(existsSync(security(repo, 'logs', `${c}.log`))).toBe(true);
      expect(json(security(repo, 'checks', `${c}.json`))).toMatchObject({ check: c, commit: expect.any(String), dirty: true });
    }
    expect(json(security(repo, 'checks', 'audit.json'))).toMatchObject({
      tool: 'pnpm 10.12.1, retire.js signatures',
      report: '.scanboard/security/audit.json',
    });
    const md = readFileSync(security(repo, 'report.md'), 'utf8');
    for (const rule of ['CVE-2026-107891', 'js/reflected-xss']) expect(md).toContain(rule);
  });
});

describe('the exit code, suppressions, the baseline, what changed', () => {
  const two = [semgrepResult('aaaa0000'), semgrepResult('bbbb1111', { severity: 'LOW', line: 8 })];

  it('--fail-on: only open findings of that severity or above count', async () => {
    const repo = tempRepo({});
    fakeTools(semgrepWrites(repo, semgrepResults(two)));
    const high = await scan(repo, ['semgrep', '--fail-on', 'high']);
    expect(high.code).toBe(0);
    expect(high.out).toContain('For the exit code: 0 of 2 open finding(s), high or above.');
    const medium = await scan(repo, ['semgrep', '--fail-on', 'MEDIUM']);
    expect(medium.code).toBe(1);
    expect(medium.out).toContain('For the exit code: 1 of 2 open finding(s), medium or above.');
    const note = await scan(repo, ['--report-only', '--fail-on', 'note']);
    expect(note.code).toBe(1);
    expect(note.out).toContain('For the exit code: 2 of 2 open finding(s).');
    const plain = await scan(repo, ['--report-only']);
    expect(plain.code).toBe(1);
    expect(plain.out).not.toMatch(/For the exit code/);
  });

  it('suppressions: one finding moved out of the open ones, the unused, expired and invalid entries reported', async () => {
    const repo = tempRepo({});
    fakeTools(semgrepWrites(repo, semgrepResults(two)));
    await scan(repo, ['semgrep']);
    const [first, second] = json(security(repo, 'findings.json')).open.map((f: { id: string }) => f.id);
    writeFileSync(
      join(repo, 'scanboard.json'),
      JSON.stringify({
        suppressions: [
          { id: first, reason: 'the format string is a constant in every caller' },
          { id: 'semgrep-00000000', reason: 'a finding fixed since, entry left behind' },
          { id: 'semgrep-11111111', reason: 'accepted until the next release', expires: '2020-01-01' },
          { id: 'nope', reason: 'x' },
        ],
      }),
    );
    fakeTools();
    const r = await scan(repo, ['--report-only']);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/Open findings: 1 · suppressed: 1\n {2}semgrep-[0-9a-f]{8} /);
    expect(r.out).toContain(second);
    expect(r.out).toContain('3 problem(s) in "suppressions" in scanboard.json: see the end of the report.');
    expect(r.out).toMatch(/^ {2}semgrep {3}2 finding\(s\) \(from \d{2}\/\d{2}\/\d{4}, /m);
    const findings = json(security(repo, 'findings.json'));
    expect(findings.suppressed).toEqual([
      expect.objectContaining({
        id: first,
        suppression: expect.objectContaining({ reason: 'the format string is a constant in every caller' }),
      }),
    ]);
    expect(findings.suppressionProblems).toEqual([
      { id: 'semgrep-00000000', problem: 'matches no current finding' },
      { id: 'semgrep-11111111', problem: 'expired on 2020-01-01' },
      { id: 'nope', problem: 'not a finding ID' },
    ]);
  });

  it('escalations: the finding stays open and carries its entry in findings.json; the unused and invalid entries reported', async () => {
    const repo = tempRepo({});
    fakeTools(semgrepWrites(repo, semgrepResults(two)));
    await scan(repo, ['semgrep']);
    const [first, second] = json(security(repo, 'findings.json')).open.map((f: { id: string }) => f.id);
    const entry = { id: first, action: 'decide whether the format string may come from a user', owner: 'web team', since: '2026-12-17' };
    writeFileSync(
      join(repo, 'scanboard.json'),
      JSON.stringify({
        suppressions: [{ id: second, reason: 'no fixed version yet: accepted until the next release' }],
        escalations: [
          entry,
          { id: second, action: 'replace the package when a release fixes it', since: '2026-12-10' },
          { id: 'semgrep-00000000', action: 'a finding fixed since, entry left behind', since: '2026-12-01' },
          { id: 'nope', action: 'x', since: '2026-12-01' },
        ],
      }),
    );
    fakeTools();
    const r = await scan(repo, ['--report-only']);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(new RegExp(`${first} .*  \\(escalated\\)`));
    expect(r.out).toContain('👤 2 escalated, waiting for a person: see Escalated in the report.');
    expect(r.out).toContain('2 problem(s) in "escalations" in scanboard.json: see the end of the report.');
    const findings = json(security(repo, 'findings.json'));
    expect(findings.open).toEqual([expect.objectContaining({ id: first, escalation: entry })]);
    expect(findings.suppressed).toEqual([
      expect.objectContaining({ id: second, escalation: expect.objectContaining({ since: '2026-12-10' }), suppression: expect.anything() }),
    ]);
    expect(findings.escalationProblems).toEqual([
      { id: 'semgrep-00000000', problem: 'matches no current finding' },
      { id: 'nope', problem: 'not a finding ID' },
    ]);
    const md = readFileSync(security(repo, 'report.md'), 'utf8');
    expect(md).toContain('## Escalated (2)');
    expect(readFileSync(security(repo, 'assessment.md'), 'utf8')).toContain('decide whether the format string may come from a user');
  });

  it('the baseline: none yet, nothing to save, saved, then only findings outside it count', async () => {
    const repo = tempRepo({});
    fakeTools();
    const none = await scan(repo, ['--report-only', '--baseline']);
    expect(none.code).toBe(0);
    expect(none.out).toContain('No baseline yet: every open finding counts (scanboard --save-baseline accepts the current ones).');
    expect(none.out).toContain('For the exit code: 0 of 0 open finding(s).');
    const nothing = await scan(repo, ['--report-only', '--save-baseline']);
    expect(nothing.out).toContain('Baseline not saved: no check has a complete result yet.');
    // no empty baseline.json left: --baseline still says there's none
    expect(existsSync(security(repo, 'baseline.json'))).toBe(false);
    expect((await scan(repo, ['--report-only', '--baseline'])).out).toContain('No baseline yet');

    fakeTools(semgrepWrites(repo, semgrepResults(two)));
    expect((await scan(repo, ['semgrep'])).code).toBe(1);
    const saved = await scan(repo, ['--report-only', '--save-baseline']);
    expect(saved.code).toBe(1);
    expect(saved.out).toContain(
      'Baseline saved (.scanboard/security/baseline.json): the current findings of semgrep are accepted; --baseline counts only others.',
    );
    expect(json(security(repo, 'baseline.json')).checks.semgrep.ids).toHaveLength(2);

    const accepted = await scan(repo, ['--report-only', '--baseline']);
    expect(accepted.code).toBe(0);
    expect(accepted.out).toMatch(/For the exit code: 0 of 2 open finding\(s\), not in the baseline of \d{2}\/\d{2}\/\d{4}, /);

    fakeTools(semgrepWrites(repo, semgrepResults([...two, semgrepResult('cccc2222', { line: 20 })])));
    const more = await scan(repo, ['semgrep', '--baseline', '--fail-on', 'low']);
    expect(more.code).toBe(1);
    expect(more.out).toMatch(/For the exit code: 1 of 3 open finding\(s\), low or above, not in the baseline of /);
  });

  it('a second run: what is new and what was fixed since the first', async () => {
    const repo = tempRepo({});
    fakeTools(semgrepWrites(repo, semgrepResults(two)));
    const first = await scan(repo, ['semgrep']);
    expect(results(first.out)).toEqual([expect.stringMatching(/^✔ semgrep: 2 finding\(s\) \(\d/)]);
    expect(json(security(repo, 'checks', 'semgrep.known.json')).findings).toHaveLength(2);

    fakeTools(semgrepWrites(repo, semgrepResults([two[1], semgrepResult('cccc2222', { line: 20 })])));
    const second = await scan(repo, ['semgrep']);
    expect(results(second.out)).toEqual([expect.stringMatching(/^✔ semgrep: 2 finding\(s\), 1 new, 1 fixed \(/)]);
    expect(second.out).toMatch(/Open findings: 2 · new: 1 · fixed: 1\n/);
    expect(second.out).toMatch(/semgrep-[0-9a-f]{8} .*src\/app\.js:20 {2}\(new\)\n/);
    const findings = json(security(repo, 'findings.json'));
    expect(findings.open.filter((f: { new?: boolean }) => f.new)).toHaveLength(1);
    expect(findings.fixed).toEqual([
      expect.objectContaining({ since: expect.objectContaining({ ranAt: expect.stringMatching(/^\d{4}-/) }) }),
    ]);

    // a failed run changes nothing of what is known
    const known = readFileSync(security(repo, 'checks', 'semgrep.known.json'), 'utf8');
    fakeTools(scanner('semgrep', { status: 4 }));
    await scan(repo, ['semgrep']);
    expect(readFileSync(security(repo, 'checks', 'semgrep.known.json'), 'utf8')).toBe(known);
  });

  it('many open findings: the first 15, then how many more', async () => {
    const repo = tempRepo({});
    fakeTools(semgrepWrites(repo, semgrepResults(Array.from({ length: 17 }, (_, i) => semgrepResult(`key${i}`, { line: i + 1 })))));
    const r = await scan(repo, ['semgrep']);
    expect(r.out.match(/^ {2}semgrep-[0-9a-f]{8} /gm)).toHaveLength(15);
    expect(r.out).toContain('  … and 2 more in the report');
  });
});

describe('a check running in another process', () => {
  it("left to that run: exit 2, shown as running; a dead run's marker removed", async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['semgrep'] }) });
    const marker = security(repo, 'checks', 'semgrep.running.json');
    const startedAt = Date.now() - 5000;
    write(marker, JSON.stringify({ pid: process.pid, startedAt }));
    fakeTools(semgrepWrites(repo, semgrepResults([])));
    const r = await scan(repo, ['semgrep']);
    expect(r.code).toBe(2);
    expect(r.out).toMatch(new RegExp(`✖ semgrep: already running in another process \\(pid ${process.pid}, since \\d{2}:\\d{2}:\\d{2}\\)`));
    expect(ran(/semgrep\.m[jt]s/)).toEqual([]);
    expect(json(security(repo, 'findings.json')).checks).toEqual([
      { check: 'semgrep', status: 'not-run', runningSince: new Date(startedAt).toISOString() },
    ]);
    expect(existsSync(marker)).toBe(true);

    write(marker, JSON.stringify({ pid: 2_000_000_000, startedAt }));
    const after = await scan(repo, ['semgrep']);
    expect(after.code).toBe(0);
    expect(ran(/semgrep\.m[jt]s/)).toHaveLength(1);
    expect(existsSync(marker)).toBe(false);
  });

  it('a run that ends early: on its way out, its markers removed and the report rewritten; Ctrl+C exits 130', async () => {
    const repo = tempRepo({});
    // a folder where report.md goes
    mkdirSync(security(repo, 'report.md'), { recursive: true });
    fakeTools(semgrepWrites(repo, semgrepResults([])));
    const r = await scan(repo, ['semgrep']);
    // the report can't be written when the check starts: exit 2 from inside the check
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/^The report can't be written: /);
    // the process ending (runScript runs its 'exit' listener): the marker goes; the report still can't be written
    const marker = security(repo, 'checks', 'semgrep.running.json');
    expect(existsSync(marker)).toBe(false);
    expect(r.onExit).toHaveLength(1);
    write(marker, JSON.stringify({ pid: process.pid, startedAt: Date.now() }));
    r.onExit[0](); // nothing of its own left running: nothing done
    expect(existsSync(marker)).toBe(true);

    const exit = vi.spyOn(process, 'exit').mockImplementation((() => undefined) as never);
    try {
      r.onSigint[0]();
      expect(exit).toHaveBeenCalledWith(130);
    } finally {
      exit.mockRestore();
    }
  });
});

describe('several images', () => {
  const images = [
    { name: 'web:1', context: '.', dockerfile: 'src/web/Dockerfile' },
    { name: 'worker:1', context: 'src/worker' },
  ];
  /** `worker:1` not there: its inspect fails, the others answer */
  const workerMissing = tool('docker', { status: 1 }, (a) => a[0] === 'image' && a[2] === 'worker:1');

  it('Scout reads each: one finding per CVE and package, naming every image; scout.sarif a run per image', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], imageScanners: ['scout'], image: images }) });
    fakeTools(...docker());
    const r = await scan(repo, []);
    expect(r.code).toBe(1);
    expect(ran(/^docker scout cves/).map((c) => c.args[2])).toEqual(['web:1', 'worker:1']);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result.target).toMatch(/^image `web:1` built [^;]+; image `worker:1` built [^;]+$/);
    expect(result.report).toBe('.scanboard/security/scout.sarif');
    const open = json(security(repo, 'findings.json')).open as { rule: string; location: string }[];
    expect(open.map((f) => f.rule)).toEqual(['CVE-2026-107891', 'CVE-2026-2']);
    expect(open.every((f) => f.location.startsWith('web:1, worker:1: '))).toBe(true);
    const sarif = json(security(repo, 'scout.sarif')) as ScoutSarif;
    expect(sarif.runs.map((x) => x.properties?.image)).toEqual(['web:1', 'worker:1']);
  });

  it('an image not built: the others scanned, the target says which; none built: skipped', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], imageScanners: ['scout'], image: images }) });
    fakeTools(workerMissing, ...docker());
    expect((await scan(repo, [])).code).toBe(1);
    expect(ran(/^docker scout cves/).map((c) => c.args[2])).toEqual(['web:1']);
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result.target).toMatch(/^image `web:1` built [^;]+; image `worker:1` not built \(scanboard --build builds it\): not scanned$/);
    expect(json(security(repo, 'findings.json')).open[0].location).toMatch(/^web:1: /);

    fakeTools(
      tool('docker', { status: 1 }, (a) => a[0] === 'image'),
      ...docker(),
    );
    expect((await scan(repo, [])).code).toBe(0);
    expect(json(security(repo, 'checks', 'image.json'))).toMatchObject({
      status: 'skipped',
      reason: 'no local images "web:1", "worker:1": build them first (scanboard --build)',
      target: 'image `web:1`; image `worker:1`',
    });
  });

  it("Trivy reads each: trivy.json the list of Trivy's reports", async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], imageScanners: ['trivy'], image: images }) });
    fakeTools(
      ...docker().slice(0, 2),
      tool(
        'docker',
        (c) => ({ effect: () => writeFileSync(argAfter(c, '-o'), 'tar') }),
        (a) => a[0] === 'save',
      ),
      tool(
        'docker',
        { effect: () => writeFileSync(data(repo, 'trivy', 'results.json'), sample('trivy-image.json')) },
        (a) => a[0] === 'run',
      ),
    );
    expect((await scan(repo, [])).code).toBe(1);
    expect(ran(/^docker save/).map((c) => c.args.at(-1))).toEqual(['web:1', 'worker:1']);
    const reports = json(security(repo, 'trivy.json'));
    expect(Array.isArray(reports) && reports.map((x: { SchemaVersion: number }) => x.SchemaVersion)).toEqual([2, 2]);
    expect(reports.map((x: { ArtifactName: string }) => x.ArtifactName)).toEqual(['web:1', 'worker:1']); // not the archive's path
    const result = json(security(repo, 'checks', 'image.json'));
    expect(result.target).toMatch(/^image `web:1` built .* \(alpine [^)]+\); image `worker:1` built .* \(alpine [^)]+\)$/);
    const open = json(security(repo, 'findings.json')).open as { location: string }[];
    expect(open.length).toBeGreaterThan(0);
    expect(open.every((f) => f.location.startsWith('web:1, worker:1: '))).toBe(true);
  });

  it('the secret scan is given each image; its target names them', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['secrets'], image: images }) });
    fakeTools(
      scanner('gitleaks', {
        status: 0,
        effect: () => {
          const r = gitleaksResults('web:1');
          r.scans.push({ scan: 'image', image: 'worker:1', target: 'image', ms: 0, leaks: [] });
          write(data(repo, 'gitleaks', 'results.json'), JSON.stringify(r));
        },
      }),
    );
    await scan(repo, []);
    expect(ran(/gitleaks\.m[jt]s/)[0].args.slice(-4)).toEqual(['--image', 'web:1', '--image', 'worker:1']);
    expect(json(security(repo, 'checks', 'secrets.json')).target).toBe(
      'git history, tree, image `web:1` (skipped: no local image), image `worker:1`',
    );
  });

  it('--build builds each, one log apiece; --image with --build needs a single image', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image'], imageScanners: ['scout'], image: images }) });
    fakeTools(
      tool('docker', { stdout: 'built\n' }, (a) => a[0] === 'build'),
      ...docker(),
    );
    expect((await scan(repo, ['--build'])).code).toBe(1);
    expect(ran(/^docker build/).map((c) => c.args)).toEqual([
      ['build', '--pull', '-t', 'web:1', '-f', 'src/web/Dockerfile', '.'],
      ['build', '--pull', '-t', 'worker:1', 'src/worker'],
    ]);
    expect(existsSync(security(repo, 'logs', 'build.log'))).toBe(true);
    expect(existsSync(security(repo, 'logs', 'build-worker-1.log'))).toBe(true);

    fakeTools(
      tool('docker', {}, (a) => a[0] === 'build'),
      ...docker(),
    );
    const r = await scan(repo, ['--build', '--image', 'x:1']);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/--build with --image tags the one image/);
    expect(ran(/^docker build/)).toEqual([]);
  });
});
