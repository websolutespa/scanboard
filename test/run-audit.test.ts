/**
 * `scanboard audit` (src/run.mts) in a temporary repository, each package manager faked with output recorded from the
 * real tool (test/samples/), OSV answered from the samples too (test/run-helpers.mts): pnpm, npm, yarn 1, 3 and 4, bun,
 * uv and pip-audit, Composer, dotnet; the tool missing or failing; several projects in one repository.
 */
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import type { AuditReport } from '../src/findings.mjs';
import { calls, fakeTools, tempRepo, tool, type Call, type Handler, type Reply } from './harness.mjs';
import { argAfter, butExploit, config, fixture, isolate, json, results, sample, scan, security } from './run-helpers.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const env = isolate();

const pnpmAudit: AuditReport = {
  advisories: {
    '1101': {
      id: 1101,
      module_name: 'postcss',
      severity: 'moderate',
      title: 'PostCSS line return parsing error',
      url: 'https://github.com/advisories/GHSA-7fh5-64p2-3v2j',
      github_advisory_id: 'GHSA-7fh5-64p2-3v2j',
      cves: ['CVE-2023-44270'],
      vulnerable_versions: '<8.4.31',
      patched_versions: '>=8.4.31',
      findings: [{ version: '8.4.14', paths: ['. > next > postcss'] }],
    },
    '1102': {
      id: 1102,
      module_name: 'esbuild',
      severity: 'high',
      title: 'esbuild dev server CORS',
      github_advisory_id: 'GHSA-67mh-4wv8-2f99',
      patched_versions: '>=0.25.0',
      findings: [{ version: '0.24.2', paths: ['. > esbuild'] }],
    },
  },
};
const pnpmProd: AuditReport = { advisories: { '1102': pnpmAudit.advisories!['1102'] } };

/** The audit check's result, and the findings report's open ones. */
const audit = (repo: string) => json(security(repo, 'checks', 'audit.json'));
const open = (repo: string) =>
  json(security(repo, 'findings.json')).open as { area: string; rule?: string; location?: string; package?: { version?: string } }[];
const configured = (...projects: { type: string; path: string }[]) => config({ checks: ['audit'], projects });

/** A command matched by its first arguments. */
const answers = (name: string, args: string[], reply: Reply | ((c: Call) => Reply)): Handler =>
  tool(name, reply, (a) => args.every((x, i) => a[i] === x) && a.length >= args.length);
const exactly = (name: string, args: string[], reply: Reply): Handler =>
  tool(name, reply, (a) => a.length === args.length && args.every((x, i) => a[i] === x));

const pnpm = (
  all: Reply = { status: 1, stdout: JSON.stringify(pnpmAudit) },
  prod: Reply = { status: 1, stdout: JSON.stringify(pnpmProd) },
) => [
  exactly('pnpm', ['audit', '--json', '--prod'], prod),
  exactly('pnpm', ['audit', '--json'], all),
  exactly('pnpm', ['--version'], { stdout: '10.12.1' }),
];

describe('pnpm', () => {
  it('all dependencies, then production ones: told apart, the report kept, exit 1', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n" });
    fakeTools(...pnpm());
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(1);
    expect(results(r.out)).toEqual([expect.stringMatching(/^✔ audit: 2 finding\(s\) \(/)]);
    const audits = calls().filter((c) => c.cmd === 'pnpm' && c.args[0] === 'audit');
    expect(audits.map((c) => c.args)).toEqual(
      expect.arrayContaining([
        ['audit', '--json'],
        ['audit', '--json', '--prod'],
      ]),
    );
    expect(audits.every((c) => c.cwd === repo)).toBe(true);
    expect(audit(repo)).toMatchObject({
      status: 'findings',
      target: 'dependencies in pnpm-lock.yaml',
      tool: 'pnpm 10.12.1',
      report: '.scanboard/security/audit.json',
    });
    expect(json(security(repo, 'audit.json'))).toEqual(pnpmAudit);
    expect(open(repo).map((f) => f.area)).toEqual(['prod-dependency', 'dev-dependency']);
  });

  it('pnpm missing, an answer that is not JSON, a JSON that is not an audit: an error, never clean', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n" });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      const r = await scan(repo, ['audit']);
      expect(r.code).toBe(2);
      expect(audit(repo).status).toBe('error');
      return audit(repo).reason as string;
    };
    expect(await reason([])).toMatch(/^pnpm audit gave no report \(exit null\): spawn pnpm ENOENT$/);
    expect(await reason(pnpm({ status: 1, stderr: ' ERR_PNPM_AUDIT_BAD_RESPONSE  The audit endpoint responded with 500' }))).toBe(
      'pnpm audit gave no report (exit 1): ERR_PNPM_AUDIT_BAD_RESPONSE  The audit endpoint responded with 500',
    );
    expect(await reason(pnpm(undefined, { status: 1, stdout: '{"error":{"code":"ENOLOCK"}}' }))).toBe(
      'pnpm audit --prod gave an unexpected report (exit 1): {"error":{"code":"ENOLOCK"}}',
    );
  });

  it('started by pnpm: the same pnpm, its script or its native binary', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n" });
    const script = join(repo, 'tools', 'pnpm', 'bin', 'pnpm.cjs');
    fakeTools(tool('node', { stdout: JSON.stringify({ advisories: {} }) }, (a) => a[0] === script && a[1] === 'audit'));
    const r = await scan(repo, ['audit'], { npm_execpath: script });
    expect(r.code).toBe(0);
    expect(calls().filter((c) => c.cmd === process.execPath && c.args[0] === script)).toHaveLength(3); // audit twice, --version

    const native = join(repo, 'tools', 'pnpm', 'pnpm-native.exe');
    fakeTools(tool('pnpm-native', { stdout: JSON.stringify({ metadata: {} }) }));
    expect((await scan(repo, ['audit'], { npm_execpath: native })).code).toBe(0);
    expect(calls().filter((c) => c.cmd === native)).toHaveLength(3);
  });

  it('no lockfile: the project not audited, an error', async () => {
    const repo = tempRepo({ 'package.json': '{}' });
    fakeTools();
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo)).toMatchObject({
      status: 'error',
      reason: 'node .: no lockfile (pnpm, npm, yarn or bun install writes one)',
      target: 'dependencies in package.json',
    });
  });

  it('no project at all: skipped', async () => {
    const repo = tempRepo({ 'README.md': '# x\n' });
    fakeTools();
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(0);
    expect(audit(repo)).toMatchObject({
      status: 'skipped',
      reason: 'no node, python, dotnet, php or wordpress project, and no script or page, found',
    });
  });
});

describe('npm', () => {
  const npmTools = (o: { all?: Reply; prod?: Reply } = {}) => [
    exactly('npm', ['audit', '--json', '--include=dev'], o.all ?? { status: 1, stdout: sample('npm-audit-all.json') }),
    exactly('npm', ['audit', '--json', '--omit=dev'], o.prod ?? { status: 1, stdout: sample('npm-audit-prod.json') }),
    exactly('npm', ['--version'], { stdout: '10.9.2' }),
  ];

  it('package-lock.json: every advisory, production ones apart, the installed versions from the lockfile', async () => {
    const repo = tempRepo({
      'package.json': fixture('node-npm', 'package.json.fixture'),
      'package-lock.json': fixture('node-npm', 'package-lock.json.fixture'),
    });
    fakeTools(...npmTools());
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(1);
    expect(audit(repo)).toMatchObject({ status: 'findings', target: 'dependencies in package-lock.json', tool: 'npm 10.9.2' });
    const found = open(repo);
    expect(found.length).toBeGreaterThan(20);
    expect(found.filter((f) => f.area === 'prod-dependency').length).toBeGreaterThan(5);
    expect(found.filter((f) => f.area === 'dev-dependency').length).toBeGreaterThan(5);
    expect(found.some((f) => f.package?.version)).toBe(true);
  });

  it("started by npm: npm's own CLI; npm-shrinkwrap.json that is not JSON: findings without versions", async () => {
    const repo = tempRepo({ 'package.json': '{}', 'npm-shrinkwrap.json': 'not json' });
    const cli = join(repo, 'nodejs', 'node_modules', 'npm', 'bin', 'npm-cli.js');
    fakeTools(
      tool('node', { status: 1, stdout: sample('npm-audit-all.json') }, (a) => a[0] === cli && a.includes('--include=dev')),
      tool('node', { status: 1, stdout: sample('npm-audit-prod.json') }, (a) => a[0] === cli && a.includes('--omit=dev')),
      tool('node', { stdout: '11.0.0' }, (a) => a[0] === cli && a[1] === '--version'),
    );
    expect((await scan(repo, ['audit'], { npm_execpath: cli })).code).toBe(1);
    expect(audit(repo)).toMatchObject({ target: 'dependencies in npm-shrinkwrap.json', tool: 'npm 11.0.0' });
    expect(open(repo).every((f) => !f.package?.version)).toBe(true);
  });

  // the install posture (posture.mts): from the project's files, judged for the npm that ran or the one it declares
  const posture = (name: string) => readFileSync(join(import.meta.dirname, 'samples', 'posture', `${name}.sample`), 'utf8');
  const cleanNpm = JSON.stringify({ auditReportVersion: 2, vulnerabilities: {}, metadata: { vulnerabilities: {} } });

  it('the install posture: settings and lockfile as audit findings in the config area, the log saying for which npm', async () => {
    const repo = tempRepo({ 'package.json': posture('package.json'), 'package-lock.json': posture('package-lock.json') });
    fakeTools(
      ...npmTools({ all: { stdout: cleanNpm }, prod: { stdout: cleanNpm } }).slice(0, 2),
      exactly('npm', ['--version'], { stdout: '11.20.0' }),
    );
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(audit(repo)).toMatchObject({ status: 'findings', tool: 'npm 11.20.0' });
    expect(
      open(repo)
        .map((f) => `${f.rule} ${f.area} ${f.location}`)
        .sort(),
    ).toEqual([
      'posture/git config package-lock.json:497',
      'posture/install-scripts config package.json',
      'posture/release-age config package.json',
      'posture/tarball config package-lock.json:485',
    ]);
    expect(readFileSync(security(repo, 'logs', 'audit.log'), 'utf8')).toContain(
      'posture of node .: npm 11.20.0 (the one that ran), 4 problem(s)\n',
    );
  });

  it('npm missing: the audit fails, the posture stays, judged for the npm the project declares', async () => {
    const pkg = JSON.stringify({ ...JSON.parse(posture('package.json')), packageManager: 'npm@12.2.3' });
    const repo = tempRepo({ 'package.json': pkg, 'package-lock.json': posture('package-lock.json'), '.npmrc': 'min-release-age=3\n' });
    fakeTools();
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo)).toMatchObject({ status: 'error', reason: 'npm not found: spawn npm ENOENT' });
    // npm 12 blocks install scripts, and min-release-age is set: the lockfile's problems alone
    expect(
      open(repo)
        .map((f) => f.rule)
        .sort(),
    ).toEqual(['posture/git', 'posture/tarball']);
  });

  it('npm missing, no JSON, an error report, the production run failing: an error', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'package-lock.json': '{}' });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      expect((await scan(repo, ['audit'])).code).toBe(2);
      return audit(repo).reason as string;
    };
    expect(await reason([])).toBe('npm not found: spawn npm ENOENT');
    expect(await reason(npmTools({ all: { status: 1, stderr: 'npm error code EAI_AGAIN' } }))).toBe(
      'npm audit --include=dev gave no report (exit 1): npm error code EAI_AGAIN',
    );
    expect(
      await reason(
        npmTools({
          prod: {
            status: 1,
            stdout: JSON.stringify({ error: { code: 'ENOLOCK', summary: 'This command requires an existing lockfile.' } }),
          },
        }),
      ),
    ).toMatch(/^npm audit --omit=dev: .*ENOLOCK/);
  });
});

describe('yarn', () => {
  const yarnVersion = (v: string) => exactly('yarn', ['--version'], { stdout: v });

  it('yarn 1: yarn audit, then the production groups; corepack never prompts', async () => {
    const repo = tempRepo({
      'package.json': fixture('node-yarn', 'package.json.fixture'),
      'yarn.lock': fixture('node-yarn', 'yarn.lock.fixture'),
    });
    fakeTools(
      yarnVersion('1.22.22'),
      exactly('yarn', ['audit', '--json'], { status: 12, stdout: sample('yarn1-audit-all.ndjson') }),
      exactly('yarn', ['audit', '--json', '--groups', 'dependencies', 'optionalDependencies'], {
        status: 4,
        stdout: sample('yarn1-audit-prod.ndjson'),
      }),
    );
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(audit(repo)).toMatchObject({ status: 'findings', target: 'dependencies in yarn.lock', tool: 'yarn 1.22.22' });
    expect(calls().find((c) => c.cmd === 'yarn')!.env).toMatchObject({ COREPACK_ENABLE_DOWNLOAD_PROMPT: '0', YARN_ENABLE_TELEMETRY: '0' });
    const posture = (f: { rule?: string }) => !!f.rule?.startsWith('posture/');
    expect(
      new Set(
        open(repo)
          .filter((f) => !posture(f))
          .map((f) => f.area),
      ),
    ).toEqual(new Set(['prod-dependency', 'dev-dependency']));
    // yarn 1 runs every dependency's install scripts: the project's posture, judged for the version that ran
    expect(open(repo).filter(posture)).toEqual([
      expect.objectContaining({ rule: 'posture/install-scripts', area: 'config', severity: 'medium', location: 'package.json' }),
    ]);
  });

  it('yarn 1 failing: no audit summary in either run; a yarn 2+ lockfile; yarn missing', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'yarn.lock': '# yarn lockfile v1\n' });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      expect((await scan(repo, ['audit'])).code).toBe(2);
      return audit(repo).reason as string;
    };
    expect(await reason([])).toBe('yarn not found (corepack enable, or npm install -g yarn): spawn yarn ENOENT');
    expect(await reason([yarnVersion('1.22.22'), answers('yarn', ['audit'], { status: 1, stderr: 'network error' })])).toMatch(
      /^yarn audit: .* \(exit 1\): network error$/,
    );
    expect(
      await reason([
        yarnVersion('1.22.22'),
        exactly('yarn', ['audit', '--json'], { stdout: sample('yarn1-audit-all.ndjson') }),
        answers('yarn', ['audit', '--json', '--groups'], { status: 1 }),
      ]),
    ).toMatch(/^yarn audit --groups dependencies optionalDependencies: /);
    writeFileSync(join(repo, 'yarn.lock'), '__metadata:\n  version: 8\n');
    expect(await reason([yarnVersion('1.22.22')])).toBe(
      "yarn.lock is for yarn 2 or later, but yarn 1.22.22 runs here: corepack enable (the project's packageManager picks the version)",
    );
  });

  it('yarn 3: yarn npm audit in npm 6 form; its install state removed again', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'yarn.lock': fixture('node-yarn-berry', 'yarn.lock.fixture') });
    const state = join(repo, '.yarn', 'install-state.gz');
    const writesState: Reply = {
      status: 1,
      stdout: sample('yarn3-audit-all.json'),
      effect: () => {
        mkdirSync(join(repo, '.yarn'), { recursive: true });
        writeFileSync(state, 'x');
      },
    };
    fakeTools(yarnVersion('3.8.7'), answers('yarn', ['npm', 'audit', '--json', '--all', '--recursive'], writesState));
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(audit(repo)).toMatchObject({ status: 'findings', tool: 'yarn 3.8.7' });
    expect(
      calls()
        .filter((c) => c.args[0] === 'npm')
        .map((c) => c.args.slice(5)),
    ).toEqual([[], ['--environment', 'production']]);
    expect(existsSync(join(repo, '.yarn'))).toBe(false);

    const reason = async (handlers: Handler[]) => {
      fakeTools(yarnVersion('3.8.7'), ...handlers);
      expect((await scan(repo, ['audit'])).code).toBe(2);
      return audit(repo).reason as string;
    };
    expect(await reason([answers('yarn', ['npm'], { status: 1, stderr: 'YN0035: request failed' })])).toBe(
      'yarn npm audit gave no report (exit 1): YN0035: request failed',
    );
    expect(await reason([answers('yarn', ['npm'], { status: 1, stdout: '[]' })])).toMatch(/^yarn npm audit: not a JSON object/);
    expect(
      await reason([
        exactly('yarn', ['npm', 'audit', '--json', '--all', '--recursive'], { status: 1, stdout: sample('yarn3-audit-all.json') }),
        answers('yarn', ['npm'], { status: 1, stdout: '{}' }),
      ]),
    ).toMatch(/^yarn npm audit --environment production: /);
  });

  it('yarn 4: the NDJSON advisories, versions and parents from yarn.lock; a .yarn folder of its own kept', async () => {
    const repo = tempRepo({
      'package.json': fixture('node-yarn-berry', 'package.json.fixture'),
      'yarn.lock': fixture('node-yarn-berry', 'yarn.lock.fixture'),
      '.yarn/releases/yarn-4.9.2.cjs': '// yarn\n',
    });
    fakeTools(
      yarnVersion('4.9.2'),
      exactly('yarn', ['npm', 'audit', '--json', '--all', '--recursive'], { status: 1, stdout: sample('yarn-berry-audit-all.ndjson') }),
      exactly('yarn', ['npm', 'audit', '--json', '--all', '--recursive', '--environment', 'production'], {
        status: 1,
        stdout: sample('yarn-berry-audit-prod.ndjson'),
        effect: () => writeFileSync(join(repo, '.yarn', 'install-state.gz'), 'x'),
      }),
    );
    expect((await scan(repo, ['audit'])).code).toBe(1);
    // yarn's own release (.yarn/releases) isn't a front-end library: nothing else to read, so no libraries part
    expect(audit(repo)).toMatchObject({ status: 'findings', tool: 'yarn 4.9.2', report: '.scanboard/security/audit.json' });
    expect(open(repo).some((f) => f.package?.version)).toBe(true);
    expect(existsSync(join(repo, '.yarn', 'releases', 'yarn-4.9.2.cjs'))).toBe(true);
    expect(existsSync(join(repo, '.yarn', 'install-state.gz'))).toBe(false);

    const reason = async (handlers: Handler[]) => {
      fakeTools(yarnVersion('4.9.2'), ...handlers);
      expect((await scan(repo, ['audit'])).code).toBe(2);
      return audit(repo).reason as string;
    };
    expect(await reason([answers('yarn', ['npm'], { status: 2, stderr: 'Usage Error' })])).toBe(
      'yarn npm audit: no advisories and exit 2: Usage Error',
    );
    expect(
      await reason([
        exactly('yarn', ['npm', 'audit', '--json', '--all', '--recursive'], { status: 0 }),
        answers('yarn', ['npm'], { status: 2 }),
      ]),
    ).toBe('yarn npm audit --environment production: no advisories and exit 2: ');
  });
});

describe('bun', () => {
  const bunTools = (
    all: Reply = { status: 1, stdout: sample('bun-audit-all.json') },
    prod: Reply = { status: 1, stdout: sample('bun-audit-prod.json') },
  ) => [
    exactly('bun', ['--version'], { stdout: '1.2.18' }),
    exactly('bun', ['audit', '--json'], all),
    exactly('bun', ['audit', '--json', '--prod'], prod),
  ];

  it('bun.lock: the advisories with versions and parents; bun.lockb: without versions', async () => {
    const repo = tempRepo({
      'package.json': fixture('node-bun', 'package.json.fixture'),
      'bun.lock': fixture('node-bun', 'bun.lock.fixture'),
    });
    fakeTools(...bunTools());
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(audit(repo)).toMatchObject({ status: 'findings', target: 'dependencies in bun.lock', tool: 'bun 1.2.18' });
    expect(open(repo)).toHaveLength(20);
    expect(open(repo).some((f) => f.package?.version)).toBe(true);

    const binary = tempRepo({ 'package.json': '{}', 'bun.lockb': '\0\0' });
    fakeTools(...bunTools());
    expect((await scan(binary, ['audit'])).code).toBe(1);
    expect(audit(binary).target).toBe('dependencies in bun.lockb');
    expect(open(binary).every((f) => !f.package?.version)).toBe(true);
  });

  it('bun missing, no JSON, a report that is not one: an error', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'bun.lock': '{ not json' });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      expect((await scan(repo, ['audit'])).code).toBe(2);
      return audit(repo).reason as string;
    };
    expect(await reason([])).toBe('bun not found (https://bun.sh): spawn bun ENOENT');
    expect(await reason(bunTools({ status: 1, stderr: 'error: lockfile has changes' }))).toBe(
      'bun audit gave no report (exit 1): error: lockfile has changes',
    );
    expect(await reason(bunTools(undefined, { status: 0, stdout: '[]' }))).toBe('bun audit --prod: not a JSON object');
  });
});

describe('python', () => {
  const pipAudit = (o: Reply = {}) =>
    answers('pip-audit', ['-r'], (c) => ({
      status: 1,
      effect: () => writeFileSync(argAfter(c, '--output'), sample('pip-audit.json')),
      ...o,
    }));
  const versions = [
    exactly('pip-audit', ['--version'], { stdout: 'pip-audit 2.9.0' }),
    exactly('uv', ['--version'], { stdout: 'uv 0.8.0 (0b2357294 2025-07-17)' }),
  ];

  it('uv.lock: exported whole and without the dev group, audited by pip-audit, rated by OSV', async () => {
    const repo = tempRepo({
      'pyproject.toml': fixture('python-uv', 'pyproject.toml.fixture'),
      'uv.lock': fixture('python-uv', 'uv.lock.fixture'),
    });
    fakeTools(
      answers('uv', ['export'], (c) => ({ stdout: sample(c.args.includes('--all-groups') ? 'uv-export-all.txt' : 'uv-export-prod.txt') })),
      pipAudit(),
      ...versions,
    );
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(1);
    expect(audit(repo)).toMatchObject({
      status: 'findings',
      target: 'dependencies in uv.lock',
      tool: 'pip-audit 2.9.0 + uv 0.8.0',
      report: '.scanboard/security/python-root.pip-audit.json',
    });
    const [pip] = calls().filter((c) => c.cmd === 'pip-audit' && c.args[0] === '-r');
    expect(pip.args).toEqual([
      '-r',
      security(repo, 'python-root.requirements.txt'),
      '--no-deps',
      '--disable-pip',
      '--format',
      'json',
      '--output',
      security(repo, 'python-root.pip-audit.json'),
      '--progress-spinner',
      'off',
    ]);
    expect(json(security(repo, 'osv-cache.json'))).toHaveProperty(['PYSEC-2024-60']);
    expect(env.fetch().urls.some((u) => u.startsWith('https://api.osv.dev/v1/vulns/'))).toBe(true);
    expect(new Set(open(repo).map((f) => f.area))).toEqual(new Set(['prod-dependency', 'dev-dependency']));
  });

  it('uv missing, or its export failing: the project not audited', async () => {
    const repo = tempRepo({ 'pyproject.toml': '[project]\nname = "x"\n', 'uv.lock': 'version = 1\n' });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      expect((await scan(repo, ['audit'])).code).toBe(2);
      return audit(repo).reason as string;
    };
    expect(await reason([])).toBe('python .: uv not found (https://docs.astral.sh/uv/, e.g. pipx install uv)');
    expect(await reason([answers('uv', ['export'], { status: 2, stderr: 'error: The lockfile needs to be updated' })])).toBe(
      'python .: uv export failed: error: The lockfile needs to be updated',
    );
    expect(
      await reason([
        answers('uv', ['export'], (c) => (c.args.includes('--all-groups') ? { stdout: 'a==1\n' } : { status: 2, stderr: 'no group' })),
      ]),
    ).toBe('python .: uv export failed: no group');
  });

  it('Pipfile.lock read directly (no uv); unreadable: said so', async () => {
    const repo = tempRepo({
      'py/Pipfile': '',
      'py/Pipfile.lock': sample('Pipfile.lock.sample'),
      'scanboard.json': configured({ type: 'python', path: 'py' }),
    });
    fakeTools(pipAudit({ status: 0 }), ...versions);
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(audit(repo)).toMatchObject({
      target: 'dependencies in py/Pipfile.lock',
      tool: 'pip-audit 2.9.0',
      report: '.scanboard/security/python-py.pip-audit.json',
    });
    expect(calls().some((c) => c.cmd === 'uv')).toBe(false);

    writeFileSync(join(repo, 'py', 'Pipfile.lock'), '{');
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo).reason).toMatch(/^python py: Pipfile\.lock unreadable: /);
  });

  it('requirements files compiled by uv, the dev ones apart; one failing to compile', async () => {
    const repo = tempRepo({ 'requirements.txt': 'requests==2.25.0\n', 'requirements/dev.txt': 'pyyaml==5.3\n' });
    fakeTools(
      answers('uv', ['pip', 'compile', 'requirements.txt'], { stdout: 'requests==2.25.0\nidna==2.10\n' }),
      answers('uv', ['pip', 'compile', 'requirements/dev.txt'], { stdout: 'pyyaml==5.3\n' }),
      pipAudit(),
      ...versions,
    );
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(audit(repo).target).toBe('dependencies in requirements.txt, requirements/dev.txt');
    expect(readFileSync(security(repo, 'python-root.requirements.txt'), 'utf8')).toBe(
      ['requests==2.25.0', 'idna==2.10', 'pyyaml==5.3', ''].join('\n'),
    );
    expect(calls().find((c) => c.args[1] === 'compile')!.args).toEqual([
      'pip',
      'compile',
      'requirements.txt',
      '--no-header',
      '--no-annotate',
      '--quiet',
    ]);

    fakeTools(answers('uv', ['pip', 'compile'], { status: 1, stderr: 'No solution found' }));
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo).reason).toBe('python .: uv pip compile requirements.txt failed: No solution found');
  });

  it("pyproject.toml without a lockfile: its own dependencies, then with its groups; setup.py; Poetry < 2's: not supported", async () => {
    const repo = tempRepo({ 'pyproject.toml': fixture('python-uv', 'pyproject.toml.fixture') });
    fakeTools(
      exactly('uv', ['pip', 'compile', 'pyproject.toml', '--no-header', '--no-annotate', '--quiet'], { stdout: 'requests==2.25.0\n' }),
      answers('uv', ['pip', 'compile', 'pyproject.toml', '--group', 'dev'], { stdout: 'requests==2.25.0\npyyaml==5.3\n' }),
      pipAudit(),
      ...versions,
    );
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(audit(repo).target).toBe('dependencies in pyproject.toml, resolved now (no lockfile)');

    fakeTools(
      exactly('uv', ['pip', 'compile', 'pyproject.toml', '--no-header', '--no-annotate', '--quiet'], { stdout: 'requests==2.25.0\n' }),
      answers('uv', ['pip', 'compile', 'pyproject.toml', '--group'], { status: 1, stderr: 'group dev not found' }),
    );
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo).reason).toBe('python .: uv pip compile pyproject.toml failed: group dev not found');

    fakeTools(answers('uv', ['pip', 'compile'], { status: 1, stderr: 'bad pyproject' }));
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo).reason).toBe('python .: uv pip compile pyproject.toml failed: bad pyproject');

    const setup = tempRepo({ 'setup.py': 'from setuptools import setup\nsetup()\n' });
    fakeTools(answers('uv', ['pip', 'compile', 'setup.py'], { stdout: '' }));
    expect((await scan(setup, ['audit'])).code).toBe(0);
    expect(audit(setup)).toMatchObject({ status: 'clean', target: 'dependencies in setup.py, resolved now (no lockfile)' });
    expect(calls().some((c) => c.cmd === 'pip-audit')).toBe(false); // nothing pinned: nothing to audit

    const poetry = tempRepo({ 'pyproject.toml': '[tool.poetry]\nname = "x"\n\n[tool.poetry.dependencies]\npython = "^3.10"\n' });
    fakeTools();
    expect((await scan(poetry, ['audit'])).code).toBe(2);
    expect(audit(poetry).reason).toMatch(/^python \.: Poetry < 2 project \(dependencies only in \[tool\.poetry\]\): not supported/);
  });

  it('nothing to audit, pip-audit missing, pip-audit writing no report', async () => {
    const empty = tempRepo({ 'scanboard.json': configured({ type: 'python', path: 'svc' }) });
    fakeTools();
    expect((await scan(empty, ['audit'])).code).toBe(2);
    expect(audit(empty)).toMatchObject({
      target: 'svc',
      reason: 'python svc: nothing to audit: no uv.lock, Pipfile.lock, requirements file or pyproject.toml',
    });

    const repo = tempRepo({ 'requirements.txt': 'requests==2.25.0\n' });
    const compile = answers('uv', ['pip', 'compile'], { stdout: 'requests==2.25.0\n' });
    fakeTools(compile);
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo).reason).toBe('python .: pip-audit not found (e.g. pipx install pip-audit, or uv tool install pip-audit)');

    fakeTools(compile, answers('pip-audit', ['-r'], { status: 2, stderr: 'ERROR: invalid requirement' }));
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo).reason).toBe('python .: pip-audit gave no report (exit 2): ERROR: invalid requirement');
  });
});

describe('php', () => {
  const composerTools = (
    auditReply: Reply = { status: 1, stdout: sample('composer-audit.json') },
    version = 'Composer version 2.8.10 2025-07-01 10:00:00',
  ) => [answers('composer', ['audit'], auditReply), exactly('composer', ['--version', '--no-ansi'], { stdout: version })];

  it('composer audit from composer.lock alone, no plugins; the versions locked, OSV for the severities', async () => {
    const repo = tempRepo({
      'composer.json': fixture('php-composer', 'composer.json.fixture'),
      'composer.lock': fixture('php-composer', 'composer.lock.fixture'),
    });
    fakeTools(...composerTools());
    expect((await scan(repo, ['audit'])).code).toBe(1);
    const [call] = calls().filter((c) => c.cmd === 'composer' && c.args[0] === 'audit');
    expect(call.args).toEqual(['audit', '--format=json', '--locked', '--no-interaction', '--no-plugins']);
    expect(audit(repo)).toMatchObject({
      status: 'findings',
      target: 'dependencies in composer.lock',
      tool: 'Composer 2.8.10',
      report: '.scanboard/security/php-root.composer-audit.json',
    });
    expect(open(repo).some((f) => f.package?.version)).toBe(true);
  });

  it('no composer.lock, Composer missing, no JSON, a report that is not one, composer.lock not JSON', async () => {
    const repo = tempRepo({ 'web/composer.json': '{}', 'scanboard.json': configured({ type: 'php', path: 'web' }) });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      expect((await scan(repo, ['audit'])).code).toBe(2);
      return audit(repo).reason as string;
    };
    expect(await reason([])).toBe('php web: no composer.lock, so its dependencies are not audited (composer update writes one)');
    expect(audit(repo).target).toBe('dependencies in web/composer.lock');
    writeFileSync(join(repo, 'web', 'composer.lock'), '{ broken');
    expect(await reason([])).toBe('php web: Composer not found: https://getcomposer.org/download/');
    expect(await reason(composerTools({ status: 1, stderr: 'PHP Fatal error: out of memory' }))).toBe(
      'php web: composer audit gave no report (exit 1): PHP Fatal error: out of memory',
    );
    expect(await reason(composerTools({ status: 0, stdout: '{"abandoned":{}}' }))).toBe(
      'php web: composer audit: no "advisories" in the report (keys: abandoned)',
    );
    expect(await reason(composerTools({ status: 0, stdout: '{"advisories":{}}' }))).toBe('php web: composer.lock is not valid JSON');
  });

  it("on Windows, cmd.exe's answer when there's no composer.bat: Composer not found; an unknown version: no tool", async () => {
    const repo = tempRepo({ 'composer.json': '{}', 'composer.lock': '{"packages":[],"packages-dev":[]}' });
    const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
    Object.defineProperty(process, 'platform', { ...platform, value: 'win32' });
    try {
      fakeTools(
        ...composerTools({
          status: 1,
          stderr: "'composer' is not recognized as an internal or external command,\noperable program or batch file.",
        }),
      );
      expect((await scan(repo, ['audit'])).code).toBe(2);
      expect(audit(repo).reason).toBe('php .: Composer not found: https://getcomposer.org/download/');
    } finally {
      Object.defineProperty(process, 'platform', platform);
    }
    fakeTools(...composerTools({ status: 0, stdout: '{"advisories":[]}' }, 'something else'));
    expect((await scan(repo, ['audit'])).code).toBe(0);
    expect(audit(repo).status).toBe('clean');
    expect(audit(repo).tool).toBeUndefined();
  });
});

describe('dotnet', () => {
  const sln = {
    'Shop.slnx': fixture('dotnet-sln', 'Shop.slnx.fixture'),
    'Shop.Api/Shop.Api.csproj': fixture('dotnet-sln', 'Shop.Api', 'Shop.Api.csproj.fixture'),
    'Shop.Api.Tests/Shop.Api.Tests.csproj': fixture('dotnet-sln', 'Shop.Api.Tests', 'Shop.Api.Tests.csproj.fixture'),
  };
  const dotnetTools = (repo: string, o: { restore?: Reply; list?: Reply } = {}) => [
    answers('dotnet', ['restore'], o.restore ?? { stdout: 'Restore complete' }),
    answers(
      'dotnet',
      ['list'],
      o.list ?? { stdout: sample('dotnet-list-vulnerable.json').replaceAll('C:/repo/', `${repo.replace(/\\/g, '/')}/`) },
    ),
    exactly('dotnet', ['--version'], { stdout: '9.0.100' }),
  ];

  it('dotnet restore, then list package --vulnerable: test projects told apart, OSV for the fixed versions', async () => {
    const repo = tempRepo({ ...sln, 'scanboard.json': configured({ type: 'dotnet', path: 'Shop.slnx' }) });
    fakeTools(...dotnetTools(repo));
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(
      calls()
        .filter((c) => c.cmd === 'dotnet' && c.args[0] !== '--version')
        .map((c) => c.args),
    ).toEqual([
      ['restore', join(repo, 'Shop.slnx')],
      ['list', join(repo, 'Shop.slnx'), 'package', '--vulnerable', '--include-transitive', '--format', 'json'],
    ]);
    expect(audit(repo)).toMatchObject({
      status: 'findings',
      target: 'NuGet packages of Shop.slnx',
      tool: '.NET SDK 9.0.100',
      report: '.scanboard/security/dotnet-Shop.slnx.json',
    });
    expect(json(security(repo, 'dotnet-Shop.slnx.json')).version).toBe(1);
    expect(env.fetch().urls).toContain('https://api.osv.dev/v1/vulns/GHSA-5crp-9r3c-p9vr');
    expect(new Set(open(repo).map((f) => f.area)).size).toBeGreaterThan(1);
  });

  it('the project gone, the SDK missing, restore failing, no report: the project not audited', async () => {
    const gone = tempRepo({ 'scanboard.json': configured({ type: 'dotnet', path: 'api/Api.csproj' }) });
    fakeTools();
    expect((await scan(gone, ['audit'])).code).toBe(2);
    expect(audit(gone)).toMatchObject({ reason: 'dotnet api/Api.csproj: not found', target: 'NuGet packages of api/Api.csproj' });

    const repo = tempRepo({ ...sln, 'scanboard.json': configured({ type: 'dotnet', path: 'Shop.slnx' }) });
    const reason = async (handlers: Handler[]) => {
      fakeTools(...handlers);
      expect((await scan(repo, ['audit'])).code).toBe(2);
      return audit(repo).reason as string;
    };
    expect(await reason([])).toBe('dotnet Shop.slnx: the .NET SDK (dotnet) not found: https://dotnet.microsoft.com/download');
    expect(await reason(dotnetTools(repo, { restore: { status: 1, stdout: 'error NU1301: Unable to load the service index' } }))).toBe(
      'dotnet Shop.slnx: dotnet restore failed (exit 1): error NU1301: Unable to load the service index',
    );
    expect(await reason(dotnetTools(repo, { list: { status: 1, stderr: 'No assets file was found' } }))).toBe(
      'dotnet Shop.slnx: dotnet list package gave no report (exit 1): No assets file was found',
    );
  });
});

describe('several projects', () => {
  it('one report per node project, problems named by project, the others still audited', async () => {
    const repo = tempRepo({
      'web/package.json': '{}',
      'web/pnpm-lock.yaml': "lockfileVersion: '9.0'\n",
      'api/package.json': '{}',
      'api/package-lock.json': '{}',
      'shop/package.json': '{}',
      'shop/yarn.lock': '',
      'app/package.json': '{}',
      'app/bun.lock': '{}',
    });
    fakeTools(...pnpm());
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(1);
    const result = audit(repo);
    expect(result).toMatchObject({ status: 'findings', tool: 'pnpm 10.12.1', report: '.scanboard/security/audit-node-web.json' });
    expect(result.target).toBe(
      'dependencies in api/package-lock.json, dependencies in app/bun.lock, dependencies in shop/yarn.lock, dependencies in web/pnpm-lock.yaml',
    );
    expect(result.reason).toBe(
      [
        'node api: npm not found: spawn npm ENOENT',
        'node app: bun not found (https://bun.sh): spawn bun ENOENT',
        'node shop: yarn not found (corepack enable, or npm install -g yarn): spawn yarn ENOENT',
      ].join('; '),
    );
    expect(existsSync(security(repo, 'audit-node-web.json'))).toBe(true);
    expect(r.out).toMatch(/^ {2}audit {5}2 finding\(s\): node api: npm not found/m);
    expect(calls().find((c) => c.cmd === 'pnpm')!.cwd).toBe(join(repo, 'web'));

    fakeTools(...pnpm({ status: 1, stdout: 'oops' }));
    expect((await scan(repo, ['audit'])).code).toBe(2);
    expect(audit(repo).reason).toMatch(/node web: pnpm audit gave no report \(exit 1\): oops/);
  });

  it('outside Windows: each package manager started as it is, not through cmd.exe', async () => {
    const repo = tempRepo({
      'web/package.json': '{}',
      'web/pnpm-lock.yaml': "lockfileVersion: '9.0'\n",
      'api/package.json': '{}',
      'api/package-lock.json': '{}',
      'shop/package.json': '{}',
      'shop/yarn.lock': '',
      'app/package.json': '{}',
      'app/bun.lock': '{}',
      'php/composer.json': '{}',
      'php/composer.lock': '{}',
    });
    const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
    Object.defineProperty(process, 'platform', { ...platform, value: 'linux' });
    try {
      fakeTools(...pnpm());
      expect((await scan(repo, ['audit'])).code).toBe(1);
    } finally {
      Object.defineProperty(process, 'platform', platform);
    }
    const started = new Set(calls().map((c) => basename(c.cmd)));
    for (const name of ['pnpm', 'npm', 'yarn', 'bun', 'composer']) expect(started).toContain(name);
    expect(started).not.toContain('cmd.exe');
  });
});

describe('exploitation: KEV and EPSS', () => {
  const node = () => tempRepo({ 'package.json': '{}', 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n" });
  type Marked = { id: string; rule: string; cve?: string[]; kev?: object; epss?: { score: number; percentile: number } };
  const marked = (repo: string) => json(security(repo, 'findings.json')).open as Marked[];

  it("each advisory's CVE (OSV asked for a GHSA without one), its EPSS, the listed one said so; a day's cache", async () => {
    const repo = node();
    fakeTools(...pnpm());
    env.fetch().kev = ['CVE-2023-44270'];
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(1);
    const [esbuild, postcss] = marked(repo);
    // severity still first: the high one, then the medium one that is exploited
    expect(esbuild).toMatchObject({ rule: 'GHSA-67mh-4wv8-2f99' });
    expect(esbuild.cve ?? esbuild.kev ?? esbuild.epss).toBeUndefined();
    expect(postcss).toMatchObject({
      rule: 'GHSA-7fh5-64p2-3v2j',
      cve: ['CVE-2023-44270'],
      kev: { cve: 'CVE-2023-44270', added: '2026-11-03' },
    });
    expect(postcss.epss!.score).toBeGreaterThan(0);
    expect(postcss.epss!.percentile).toBeLessThanOrEqual(1);
    // nothing to say in the target when both were read
    expect(audit(repo).target).toBe('dependencies in pnpm-lock.yaml');
    expect(env.fetch().urls).toEqual([
      'https://api.osv.dev/v1/vulns/GHSA-67mh-4wv8-2f99',
      expect.stringMatching(/^https:\/\/www\.cisa\.gov\/.*known_exploited_vulnerabilities\.json$/),
      'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
    ]);
    expect(butExploit(env.fetch().urls)).toHaveLength(1);
    expect(existsSync(security(repo, 'kev.json')) && existsSync(security(repo, 'epss.csv.gz'))).toBe(true);

    expect(r.out).toMatch(/PostCSS line return parsing error · postcss@8\.4\.14 {2}\(exploited\)/);
    expect(r.out).toMatch(/🔥 1 known to be exploited \(in CISA's catalogue of Known Exploited Vulnerabilities/);
    const md = readFileSync(security(repo, 'report.md'), 'utf8');
    expect(md).toMatch(/\*\*🔥 1 known to be exploited\*\*/);
    expect(md).toMatch(/- \*\*Exploitation:\*\* known to be exploited: CVE-2023-44270 in CISA's KEV catalogue since 2026-11-03 · EPSS /);
    const page = readFileSync(security(repo, 'report.html'), 'utf8');
    expect(page).toContain('<span class="exploited"');
    expect(page).toContain('data-exploited="kev"');

    // again the same day: the cached catalogues and OSV's cached answer, nothing downloaded
    fakeTools(...pnpm());
    await scan(repo, ['audit']);
    expect(env.fetch().urls).toHaveLength(3);
    expect(marked(repo)[1].kev).toBeDefined();
  });

  it('the catalogues unreachable: the findings with their CVE only, the target says why, the exit code as ever', async () => {
    const repo = node();
    fakeTools(...pnpm());
    env.fetch().exploit = 'offline';
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(1);
    expect(audit(repo)).toMatchObject({
      status: 'findings',
      target:
        'dependencies in pnpm-lock.yaml; KEV not read (www.cisa.gov unreachable (getaddrinfo ENOTFOUND www.cisa.gov)); EPSS not read (epss.empiricalsecurity.com unreachable (getaddrinfo ENOTFOUND epss.empiricalsecurity.com))',
    });
    const [, postcss] = marked(repo);
    expect(postcss.cve).toEqual(['CVE-2023-44270']);
    expect(postcss.kev ?? postcss.epss).toBeUndefined();
    expect(r.out).not.toMatch(/known to be exploited|\(exploited\)/);
  });

  it('--fail-on exploited: exit 1 only for the listed ones; with a severity, for either', async () => {
    const repo = node();
    fakeTools(...pnpm());
    // nothing listed: the high and the medium one don't count
    const none = await scan(repo, ['audit', '--fail-on', 'exploited']);
    expect(none.code).toBe(0);
    expect(none.out).toContain('For the exit code: 0 of 2 open finding(s), known to be exploited.');
    expect(audit(repo).kevChecked).toBe(true);
    expect(json(security(repo, 'findings.json')).checks[0].kevChecked).toBe(true);

    // the medium one listed (the catalogue of another day: today's is cached)
    rmSync(security(repo, 'kev.json'));
    env.fetch().kev = ['CVE-2023-44270'];
    fakeTools(...pnpm());
    const listed = await scan(repo, ['audit', '--fail-on', 'Exploited']);
    expect(listed.code).toBe(1);
    expect(listed.out).toContain('For the exit code: 1 of 2 open finding(s), known to be exploited.');
    fakeTools();
    // from the last results too; a severity and "exploited": the high one, and the listed medium one
    expect((await scan(repo, ['--report-only', '--fail-on', 'exploited'])).code).toBe(1);
    const either = await scan(repo, ['--report-only', '--fail-on', 'high,exploited']);
    expect(either.code).toBe(1);
    expect(either.out).toContain('For the exit code: 2 of 2 open finding(s), high or above or known to be exploited.');
    const critical = await scan(repo, ['--report-only', '--fail-on', 'exploited, critical']);
    expect(critical.out).toContain('For the exit code: 1 of 2 open finding(s), critical or above or known to be exploited.');
    // every finding counts already: nothing to add
    const all = await scan(repo, ['--report-only', '--fail-on', 'note,exploited']);
    expect(all.out).toContain('For the exit code: 2 of 2 open finding(s).');

    // accepted in the baseline: it doesn't count, listed or not
    await scan(repo, ['--report-only', '--save-baseline']);
    const accepted = await scan(repo, ['--report-only', '--baseline', '--fail-on', 'exploited']);
    expect(accepted.code).toBe(0);
    expect(accepted.out).toMatch(/For the exit code: 0 of 2 open finding\(s\), known to be exploited, not in the baseline of /);
  });

  it("--fail-on exploited, KEV not read when the check ran: it can't tell, exit 2; not for a severity alone", async () => {
    const repo = node();
    fakeTools(...pnpm());
    env.fetch().exploit = 'offline';
    const r = await scan(repo, ['audit', '--fail-on', 'exploited']);
    expect(r.code).toBe(2);
    expect(audit(repo).kevChecked).toBe(false);
    expect(r.out).toContain('For the exit code: 0 of 2 open finding(s), known to be exploited.');
    // both of the check's: the mark is the result's, not each finding's
    expect(r.err).toMatch(
      /✖ --fail-on exploited can't tell for 2 open vulnerabilities of audit: KEV wasn't read when it ran .*Run again: scanboard audit$/m,
    );
    fakeTools();
    // with a severity: the high one counts anyway, the medium one still can't be told
    const either = await scan(repo, ['--report-only', '--fail-on', 'high,exploited']);
    expect(either.code).toBe(2);
    expect(either.err).toMatch(/can't tell for 1 open vulnerability of audit/);
    // KEV decides nothing without "exploited"
    const high = await scan(repo, ['--report-only', '--fail-on', 'high']);
    expect(high.code).toBe(1);
    expect(high.err).toBe('');

    // a result from a version without the mark: the same
    const file = security(repo, 'checks', 'audit.json');
    const old = json(file);
    delete old.kevChecked;
    writeFileSync(file, JSON.stringify(old));
    expect((await scan(repo, ['--report-only', '--fail-on', 'exploited'])).code).toBe(2);

    // run again, the catalogue there: told
    env.fetch().exploit = 'ok';
    fakeTools(...pnpm());
    const again = await scan(repo, ['audit', '--fail-on', 'exploited']);
    expect(again.code).toBe(0);
    expect(again.err).toBe('');
  });

  it('nothing found, or nothing with a CVE: neither catalogue is downloaded', async () => {
    const repo = node();
    fakeTools(...pnpm({ stdout: JSON.stringify({ advisories: {} }) }, { stdout: JSON.stringify({ advisories: {} }) }));
    expect((await scan(repo, ['audit'])).code).toBe(0);
    expect(env.fetch().urls).toEqual([]);
    const noCve = { advisories: { '1102': pnpmAudit.advisories!['1102'] } };
    fakeTools(...pnpm({ status: 1, stdout: JSON.stringify(noCve) }, { status: 1, stdout: JSON.stringify(noCve) }));
    expect((await scan(repo, ['audit'])).code).toBe(1);
    expect(env.fetch().urls).toEqual(['https://api.osv.dev/v1/vulns/GHSA-67mh-4wv8-2f99']);
  });
});

describe('licences', () => {
  const lockedRepo = (policy?: object) =>
    tempRepo({
      'package.json': sample('devdep/package.json.sample'),
      'pnpm-lock.yaml': sample('devdep/pnpm-lock.yaml.sample'),
      'scanboard.json': config({ checks: ['audit'], ...(policy ? { licences: policy } : {}) }),
    });
  const clean = { status: 0, stdout: JSON.stringify({ advisories: {} }) };
  /** npm's registry: qs under BSD-3-Clause, everything else MIT */
  const registry = (url: string) => {
    const m = /^https:\/\/registry\.npmjs\.org\/([^/]+)\/([^/]+)$/.exec(url);
    if (!m) return undefined;
    return Response.json({ name: decodeURIComponent(m[1]), license: m[1] === 'qs' ? 'BSD-3-Clause' : 'MIT' });
  };

  it('a policy: each production dependency judged, a denied one a licence finding, kept apart and out of the exit code', async () => {
    const repo = lockedRepo({ deny: ['BSD-*'] });
    env.fetch().registry = registry;
    fakeTools(...pnpm(clean, clean));
    const r = await scan(repo, ['audit']);
    expect(r.code).toBe(0);
    // production only: express's, not debug 4.3.4 (a dev dependency)
    const asked = env.fetch().urls.filter((u) => u.startsWith('https://registry.npmjs.org/'));
    expect(asked).toContain('https://registry.npmjs.org/qs/6.7.0');
    expect(asked).not.toContain('https://registry.npmjs.org/debug/4.3.4');
    const data = json(security(repo, 'findings.json'));
    expect(data.open).toEqual([]);
    expect(data.licences).toEqual([
      expect.objectContaining({
        check: 'audit',
        severity: 'high',
        rule: 'licence/denied',
        title: 'qs 6.7.0: BSD-3-Clause, denied by the licence policy (BSD-3-Clause)',
        details: 'read from the npm registry · node .',
        licence: true,
      }),
    ]);
    expect(audit(repo)).toMatchObject({ status: 'findings' });
    expect(readFileSync(security(repo, 'report.md'), 'utf8')).toMatch(/\n## Licences \(1\)\n\nProduction dependencies whose licence/);
    expect(readFileSync(security(repo, 'report.html'), 'utf8')).toContain('<h2>Licences</h2>');
    expect(r.out).toMatch(/\nLicence findings: 1 \(in the report's Licences section; not counted for the exit code\)/);
    // the answers are kept: the next run asks nothing
    env.fetch().urls.length = 0;
    await scan(repo, ['audit']);
    expect(env.fetch().urls.filter((u) => u.startsWith('https://registry.npmjs.org/'))).toEqual([]);
  });

  it('accepted in "licences.packages": no finding; the registry unreachable: in the reason, never allowed', async () => {
    const accepted = lockedRepo({ deny: ['BSD-*'], packages: { qs: 'reviewed: BSD-3-Clause is fine for this client' } });
    env.fetch().registry = registry;
    fakeTools(...pnpm(clean, clean));
    await scan(accepted, ['audit']);
    expect(json(security(accepted, 'findings.json')).licences).toEqual([]);

    const offline = lockedRepo({ deny: ['BSD-*'] });
    env.fetch().registry = undefined;
    const r = await scan(offline, ['audit']);
    expect(r.code).toBe(0);
    expect(audit(offline).reason).toMatch(
      /^node \.: registry\.npmjs\.org unreachable \(no network in tests: .*\): the licences of \d+ package\(s\) not checked$/,
    );
    expect(json(security(offline, 'findings.json')).licences).toEqual([]);
  });

  it('no policy: no licence read, no registry asked', async () => {
    const repo = lockedRepo();
    fakeTools(...pnpm(clean, clean));
    await scan(repo, ['audit']);
    expect(env.fetch().urls.filter((u) => u.startsWith('https://registry.npmjs.org/'))).toEqual([]);
    expect(json(security(repo, 'findings.json')).licences).toEqual([]);
  });
});
