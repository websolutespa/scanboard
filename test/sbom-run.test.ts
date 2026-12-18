/**
 * `scanboard sbom` (src/sbom-run.mts), run in a temporary repository with docker (syft), uv and dotnet faked
 * (test/harness.mts): the commands it starts, the production filter it picks for each project type and lockfile, the
 * files it writes, what it prints and its exit code. The converters themselves are test/sbom.test.ts's.
 */
import { existsSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SYFT_IMAGE } from '../src/sbom.mjs';
import { calls, fakeTools, runScript, tempDir, tempRepo, tool, type Call, type Handler } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const sample = (file: string) => readFileSync(join(import.meta.dirname, 'samples', 'devdep', file), 'utf8');
const VERSION = (JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')) as { version: string }).version;

const sbom = (cwd: string, argv: string[] = [], env: Record<string, string | undefined> = {}) =>
  runScript('sbom-run', {
    cwd,
    argv: ['sbom', ...argv],
    env: { SCANBOARD_DATA_DIR: undefined, DOTNET_CLI_TELEMETRY_OPTOUT: undefined, DOTNET_NOLOGO: undefined, ...env },
  });

const config = (projects: { type: string; path: string }[]) => JSON.stringify({ projects });

/** The folder syft scans (its read-only /src mount). */
const sourceOf = (args: string[]) =>
  /^type=bind,source=(.*),target=\/src,readonly$/.exec(args.find((a) => a.endsWith('target=/src,readonly')) ?? '')?.[1];

const lib = (name: string, version: string, ...paths: string[]) => ({
  'bom-ref': `pkg:x/${name}@${version}`,
  type: 'library',
  name,
  version,
  properties: paths.map((p, i) => ({ name: `syft:location:${i}:path`, value: `/${p}` })),
});

/** What syft lists for the devdep sample (test/samples/devdep): production's packages, the dev dependency's, a file, the project. */
const nodeBom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  version: 1,
  metadata: { tools: { components: [{ type: 'application', name: 'syft', version: '1.57.2' }] } },
  components: [
    lib('express', '4.17.1'),
    lib('debug', '2.6.9'),
    lib('debug', '4.3.4'),
    lib('ms', '2.1.2'),
    { type: 'file', name: '/package-lock.json' },
    lib('t', '1.0.0'),
  ],
  dependencies: [
    { ref: 'pkg:x/express@4.17.1', dependsOn: ['pkg:x/debug@2.6.9'] },
    { ref: 'pkg:x/debug@4.3.4', dependsOn: ['pkg:x/ms@2.1.2'] },
  ],
};

/** syft in Docker answering, per scanned folder, with `bom` (an object: its JSON on stdout). */
const syft = (bom: (dir: string) => object | string | undefined = () => nodeBom): Handler =>
  tool(
    'docker',
    (call) => {
      const b = bom(sourceOf(call.args)!);
      if (b === undefined) return undefined;
      return { stdout: typeof b === 'string' ? b : JSON.stringify(b) };
    },
    (a) => a[0] === 'run',
  );

const written = (file: string) => JSON.parse(readFileSync(file, 'utf8')) as typeof nodeBom & { metadata: Record<string, unknown> };
const names = (file: string) =>
  written(file)
    .components.map((c) => `${c.name}@${'version' in c ? c.version : ''}`)
    .sort();
const dockerCalls = (): Call[] => calls().filter((c) => c.cmd === 'docker');

const PROD = ['debug@2.6.9', 'express@4.17.1'];
const ALL = ['debug@2.6.9', 'debug@4.3.4', 'express@4.17.1', 'ms@2.1.2'];

describe('scanboard sbom', () => {
  it('a node project at the root: syft in Docker, production only, written to <dataDir>/sbom, exit 0', async () => {
    const repo = tempRepo({ 'package.json': sample('package.json.sample'), 'pnpm-lock.yaml': sample('pnpm-lock.yaml.sample') });
    fakeTools(syft());
    const r = await sbom(repo);
    expect(r.code).toBe(0);
    expect(r.err).toBe('');

    expect(dockerCalls()).toHaveLength(1);
    const run = dockerCalls()[0];
    expect(run.cwd).toBe(repo);
    expect(run.args).toEqual([
      'run',
      '--rm',
      '--network',
      'none',
      '--mount',
      `type=bind,source=${repo},target=/src,readonly`,
      '-e',
      'SYFT_CHECK_FOR_APP_UPDATE=false',
      SYFT_IMAGE,
      'scan',
      'dir:/src',
      '--override-default-catalogers',
      'javascript-lock-cataloger',
      '--exclude',
      './**/node_modules/**',
      '--exclude',
      './**/vendor/**',
      '--exclude',
      './**/.venv/**',
      '--exclude',
      './**/venv/**',
      '--output',
      'cyclonedx-json@1.6',
      '--quiet',
    ]);

    const file = join(repo, '.scanboard', 'sbom', 'node-root.cdx.json');
    expect(names(file)).toEqual(PROD);
    const bom = written(file);
    expect(bom.metadata.component).toMatchObject({ 'bom-ref': 'project', name: 't', version: '1.0.0', purl: 'pkg:npm/t@1.0.0' });
    expect((bom.metadata.tools as { components: { name: string; version: string }[] }).components).toEqual([
      expect.objectContaining({ name: 'syft' }),
      expect.objectContaining({ name: 'scanboard', version: VERSION }),
    ]);
    expect(readFileSync(file, 'utf8')).toMatch(/\n$/);
    expect(r.out).toBe(`✔ node .: 2 components (production per pnpm-lock.yaml) → ${join('.scanboard', 'sbom', 'node-root.cdx.json')}`);
  });

  it('each node lockfile: its production filter, or every package with a note', async () => {
    const pkg = sample('package.json.sample');
    const repo = tempRepo({
      'scanboard.json': config([
        { type: 'node', path: 'npm' },
        { type: 'node', path: 'shrink' },
        { type: 'node', path: 'yarn1' },
        { type: 'node', path: 'yarn4' },
        { type: 'node', path: 'bun' },
        { type: 'node', path: 'bunb' },
        { type: 'node', path: 'none' },
        { type: 'node', path: 'broken' },
        { type: 'node', path: 'emptyyarn' },
      ]),
      'npm/package.json': pkg,
      'npm/package-lock.json': sample('package-lock.json.sample'),
      'shrink/package.json': pkg,
      'shrink/npm-shrinkwrap.json': sample('package-lock.json.sample'),
      'yarn1/package.json': pkg,
      'yarn1/yarn.lock': sample('yarn1.lock.sample'),
      'yarn4/package.json': pkg,
      'yarn4/yarn.lock': sample('yarn4.lock.sample'),
      'bun/package.json': pkg,
      'bun/bun.lock': sample('bun.lock.sample'),
      'bunb/package.json': pkg,
      'bunb/bun.lockb': 'binary',
      'none/package.json': pkg,
      'broken/package.json': pkg,
      'broken/package-lock.json': '{ not json',
      'emptyyarn/package.json': pkg,
      'emptyyarn/yarn.lock': '# yarn lockfile v1\n',
    });
    fakeTools(syft());
    const r = await sbom(repo);
    expect(r.code).toBe(0);
    const out = (slug: string) => join(repo, '.scanboard', 'sbom', `node-${slug}.cdx.json`);
    for (const p of ['npm', 'shrink', 'yarn1', 'yarn4', 'bun']) expect(names(out(p)), p).toEqual(PROD);
    for (const p of ['bunb', 'none', 'broken', 'emptyyarn']) expect(names(out(p)), p).toEqual(ALL);
    expect(dockerCalls().map((c) => sourceOf(c.args))).toEqual(
      ['npm', 'shrink', 'yarn1', 'yarn4', 'bun', 'bunb', 'none', 'broken', 'emptyyarn'].map((p) => join(repo, p)),
    );

    expect(r.out).toContain('✔ node npm: 2 components (production per package-lock.json)');
    expect(r.out).toContain('✔ node shrink: 2 components (production per npm-shrinkwrap.json)');
    expect(r.out).toContain('✔ node yarn4: 2 components (production per yarn.lock)');
    expect(r.out).toContain('✔ node bun: 2 components (production per bun.lock)');
    expect(r.out).toContain(
      "✔ node bunb: 4 components (with dev dependencies: bun.lockb can't be read for them (bun install --save-text-lockfile writes bun.lock))",
    );
    expect(r.out).toContain('✔ node none: 4 components (with dev dependencies: no lockfile)');
    expect(r.out).toContain("✔ node broken: 4 components (with dev dependencies: package-lock.json can't be read for them)");
    expect(r.out).toContain("✔ node emptyyarn: 4 components (with dev dependencies: yarn.lock can't be read for them)");
  });

  it("yarn workspaces: each workspace's package.json says what's production", async () => {
    // the root has no dependencies of its own: express comes from a workspace's package.json
    const yarn = sample('yarn1.lock.sample');
    const ws = JSON.stringify({ name: 'w', dependencies: { express: '4.17.1' } });
    const repo = tempRepo({
      'scanboard.json': config([
        { type: 'node', path: 'arr' },
        { type: 'node', path: 'obj' },
        { type: 'node', path: 'badroot' },
        { type: 'node', path: 'noroot' },
        { type: 'node', path: 'nothing' },
      ]),
      // the array form: packages/*, a hidden folder and node_modules not searched
      'arr/package.json': JSON.stringify({ name: 'arr', workspaces: ['packages/*/'], devDependencies: { debug: '4.3.4' } }),
      'arr/yarn.lock': yarn,
      'arr/packages/web/package.json': ws,
      'arr/packages/.hidden/package.json': '{ not json',
      'arr/packages/node_modules/x/package.json': '{ not json',
      // the object form, `**` to any depth, a plain folder, a folder that isn't there, a package.json that isn't JSON
      'obj/package.json': JSON.stringify({ name: 'obj', workspaces: { packages: ['libs/**', 'apps/site', 'missing/*'] } }),
      'obj/yarn.lock': yarn,
      'obj/libs/a/b/package.json': ws,
      'obj/libs/a/c.txt': '',
      'obj/apps/site/package.json': '{ not json',
      // a root package.json that isn't JSON, or none: no manifest, nothing reached from them
      'badroot/package.json': '{ not json',
      'badroot/yarn.lock': yarn,
      'noroot/yarn.lock': yarn,
      // no workspaces, no dependencies
      'nothing/package.json': JSON.stringify({ name: 'nothing' }),
      'nothing/yarn.lock': yarn,
    });
    fakeTools(syft());
    const r = await sbom(repo);
    expect(r.code).toBe(0);
    const out = (slug: string) => join(repo, '.scanboard', 'sbom', `node-${slug}.cdx.json`);
    expect(names(out('arr'))).toEqual(PROD);
    expect(names(out('obj'))).toEqual(PROD);
    for (const p of ['badroot', 'noroot', 'nothing']) expect(names(out(p)), p).toEqual([]);
    // a project without a name in its manifest: its folder's
    expect(written(out('badroot')).metadata.component).toMatchObject({ name: 'badroot' });
    expect(r.out).toContain('✔ node noroot: 0 components (production per yarn.lock)');
  });

  it('python: uv.lock through uv export, Pipfile.lock, requirements files; uv failing keeps everything', async () => {
    const pyBom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [
        lib('Django', '5.0.1', 'requirements.txt'),
        lib('zope_interface', '6.0', 'requirements/base.txt', 'requirements-dev.txt'),
        lib('pytest', '8.0.0', 'requirements-dev.txt'),
        lib('black', '24.1.0', 'requirements/test.txt'),
      ],
    };
    const repo = tempRepo({
      'scanboard.json': config([
        { type: 'python', path: 'uv' },
        { type: 'python', path: 'uvbad' },
        { type: 'python', path: 'pipenv' },
        { type: 'python', path: 'req' },
      ]),
      'uv/pyproject.toml': '[project]\nname = "svc"\nversion = "2.0"\ndependencies = ["django>=5"]\n',
      'uv/uv.lock': 'version = 1\n',
      'uvbad/pyproject.toml': '[project]\nname = "bad"\n',
      'uvbad/uv.lock': 'version = 1\n',
      'pipenv/Pipfile.lock': JSON.stringify({
        default: { django: { version: '==5.0.1' }, 'zope.interface': { version: '==6.0' } },
        develop: { pytest: { version: '==8.0.0' } },
      }),
      'req/requirements.txt': 'Django==5.0.1\n',
    });
    fakeTools(
      syft(() => pyBom),
      tool('uv', (c) =>
        c.cwd?.endsWith('uvbad')
          ? { status: 2, stderr: 'error: lockfile out of date\nrun uv lock' }
          : { stdout: 'django==5.0.1\nblack==24.1.0 ; python_version >= "3.9"\n' },
      ),
    );
    const r = await sbom(repo);
    expect(r.code).toBe(0);

    const uv = calls().filter((c) => c.cmd === 'uv');
    expect(uv.map((c) => c.cwd)).toEqual([join(repo, 'uv'), join(repo, 'uvbad')]);
    expect(uv[0].args).toEqual([
      'export',
      '--frozen',
      '--no-hashes',
      '--no-emit-project',
      '--no-header',
      '--no-annotate',
      '--format',
      'requirements-txt',
      '--no-default-groups',
    ]);
    expect(dockerCalls().every((c) => c.args.includes('python-package-cataloger'))).toBe(true);

    const out = (slug: string) => join(repo, '.scanboard', 'sbom', `python-${slug}.cdx.json`);
    expect(names(out('uv'))).toEqual(['Django@5.0.1', 'black@24.1.0']);
    expect(written(out('uv')).metadata.component).toMatchObject({ name: 'svc', version: '2.0', purl: 'pkg:pypi/svc@2.0' });
    expect(names(out('uvbad'))).toHaveLength(4);
    expect(names(out('pipenv'))).toEqual(['Django@5.0.1', 'zope_interface@6.0']);
    expect(names(out('req'))).toEqual(['Django@5.0.1', 'zope_interface@6.0']);

    expect(r.out).toContain("✔ python uv: 2 components (production per uv.lock's production export)");
    expect(r.out).toContain(
      "✔ python uvbad: 4 components (with dev dependencies: uv export failed, so dev dependencies can't be told apart (error: lockfile out of date / run uv lock))",
    );
    expect(r.out).toContain("✔ python pipenv: 2 components (production per Pipfile.lock's default section)");
    expect(r.out).toContain('✔ python req: 2 components (production per the requirements files that are not dev ones;');
  });

  it('python: uv not installed, the error says so', async () => {
    const repo = tempRepo({ 'scanboard.json': config([{ type: 'python', path: '.' }]), 'uv.lock': 'version = 1\n' });
    fakeTools(syft(() => ({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [lib('a', '1.0')] })));
    const r = await sbom(repo);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/✔ python \.: 1 component \(with dev dependencies: uv export failed, .*\(spawn uv ENOENT\)\)/);
  });

  it('php: syft with the composer.lock cataloger, every package, no note', async () => {
    const repo = tempRepo({
      'scanboard.json': config([{ type: 'php', path: 'site' }]),
      'site/composer.json': JSON.stringify({ name: 'acme/site', require: { php: '>=8.2', 'monolog/monolog': '^3' } }),
      'site/composer.lock': '{}',
    });
    fakeTools(
      syft(() => ({
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        version: 1,
        components: [lib('monolog', '3.5.0'), lib('psr/log', '3.0.0')],
      })),
    );
    const r = await sbom(repo);
    expect(r.code).toBe(0);
    expect(dockerCalls()[0].args).toContain('php-composer-lock-cataloger');
    expect(sourceOf(dockerCalls()[0].args)).toBe(join(repo, 'site'));
    const file = join(repo, '.scanboard', 'sbom', 'php-site.cdx.json');
    expect(names(file)).toEqual(['monolog@3.5.0', 'psr/log@3.0.0']);
    expect(written(file).metadata.component).toMatchObject({ name: 'acme/site' });
    expect(r.out).toBe(`✔ php site: 2 components → ${join('.scanboard', 'sbom', 'php-site.cdx.json')}`);
  });

  it('.NET: dotnet restore and list, test projects left out, telemetry off; no docker', async () => {
    const repo = tempRepo({
      'scanboard.json': config([{ type: 'dotnet', path: 'src/Api/Api.csproj' }]),
      'src/Api/Api.csproj': '<Project Sdk="Microsoft.NET.Sdk"></Project>',
      'tests/Api.Tests/Api.Tests.csproj': '<Project><ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" /></ItemGroup></Project>',
    });
    const project = join(repo, 'src', 'Api', 'Api.csproj');
    const report = {
      version: 1,
      projects: [
        {
          path: project,
          frameworks: [
            {
              framework: 'net9.0',
              topLevelPackages: [{ id: 'Serilog', requestedVersion: '4.0.0', resolvedVersion: '4.0.0' }],
              transitivePackages: [{ id: 'System.Text.Json', resolvedVersion: '9.0.0' }],
            },
          ],
        },
        {
          path: join(repo, 'tests', 'Api.Tests', 'Api.Tests.csproj'),
          frameworks: [{ framework: 'net9.0', topLevelPackages: [{ id: 'xunit', resolvedVersion: '2.9.0' }] }],
        },
      ],
    };
    const env: Record<string, string | undefined>[] = [];
    fakeTools(
      tool('dotnet', (c) => {
        env.push({ telemetry: process.env.DOTNET_CLI_TELEMETRY_OPTOUT, logo: process.env.DOTNET_NOLOGO });
        return c.args[0] === 'restore' ? { stdout: 'Restored.' } : { stdout: JSON.stringify(report) };
      }),
    );
    const r = await sbom(repo);
    expect(r.code).toBe(0);
    expect(
      calls()
        .filter((c) => c.cmd === 'dotnet')
        .map((c) => c.args),
    ).toEqual([
      ['restore', project],
      ['list', project, 'package', '--include-transitive', '--format', 'json'],
    ]);
    expect(env).toEqual([
      { telemetry: '1', logo: '1' },
      { telemetry: '1', logo: '1' },
    ]);
    expect(dockerCalls()).toEqual([]);
    const file = join(repo, '.scanboard', 'sbom', 'dotnet-src-Api-Api.csproj.cdx.json');
    expect(names(file)).toEqual(['Serilog@4.0.0', 'System.Text.Json@9.0.0']);
    expect(written(file).metadata.component).toMatchObject({ name: 'Api', purl: 'pkg:nuget/Api' });
    expect(r.out).toMatch(/^✔ dotnet src\/Api\/Api\.csproj: 2 components → /);
  });

  it('.NET: telemetry settings already in the environment are kept', async () => {
    const repo = tempRepo({ 'scanboard.json': config([{ type: 'dotnet', path: 'App.sln' }]), 'App.sln': '' });
    let seen: string | undefined;
    fakeTools(
      tool('dotnet', (c) => {
        seen = process.env.DOTNET_CLI_TELEMETRY_OPTOUT;
        return c.args[0] === 'restore' ? {} : { stdout: JSON.stringify({ projects: [] }) };
      }),
    );
    const r = await sbom(repo, [], { DOTNET_CLI_TELEMETRY_OPTOUT: '0' });
    expect(r.code).toBe(0);
    expect(seen).toBe('0');
    expect(r.out).toContain('✔ dotnet App.sln: 0 components');
    expect(existsSync(join(repo, '.scanboard', 'sbom', 'dotnet-App.sln.cdx.json'))).toBe(true);
  });

  it('what fails is reported, the others still written; exit 2', async () => {
    const repo = tempRepo({
      'scanboard.json': config([
        { type: 'node', path: 'ok' },
        { type: 'node', path: 'syftfails' },
        { type: 'node', path: 'notjson' },
        { type: 'node', path: 'notcdx' },
        { type: 'php', path: 'nodocker' },
        { type: 'dotnet', path: 'nosdk/A.csproj' },
        { type: 'dotnet', path: 'norestore/B.csproj' },
        { type: 'dotnet', path: 'nolist/C.csproj' },
      ]),
      'ok/package.json': sample('package.json.sample'),
      'ok/package-lock.json': sample('package-lock.json.sample'),
    });
    const answers: Record<string, object | string> = {
      ok: nodeBom,
      notjson: 'line 1\nline 2\nWARN something',
      notcdx: { bomFormat: 'SPDX' },
    };
    fakeTools(
      tool('docker', { status: 1, stderr: 'a\nb\nc\nd\ne\nf\nunable to scan' }, (a) => a.some((x) => x.includes('syftfails'))),
      syft((dir) => answers[dir.split(/[\\/]/).pop()!]),
      tool('dotnet', { status: null, error: Object.assign(new Error('spawn dotnet ENOENT'), { code: 'ENOENT' }) }, (a) =>
        a[1].includes('nosdk'),
      ),
      tool(
        'dotnet',
        { status: 1, stdout: 'error NU1101: Unable to find package X' },
        (a) => a[0] === 'restore' && a[1].includes('norestore'),
      ),
      tool('dotnet', {}, (a) => a[0] === 'restore'),
      tool('dotnet', { status: 1, stderr: 'not a project' }, (a) => a[0] === 'list'),
    );
    const r = await sbom(repo);
    expect(r.code).toBe(2);
    expect(r.out).toContain('✔ node ok: 2 components (production per package-lock.json)');
    expect(existsSync(join(repo, '.scanboard', 'sbom', 'node-ok.cdx.json'))).toBe(true);
    const err = r.err.split('\n');
    expect(err).toEqual([
      '✖ node syftfails: syft failed (exit 1): c / d / e / f / unable to scan',
      '✖ node notjson: syft gave no SBOM: line 1 / line 2 / WARN something',
      '✖ node notcdx: bomFormat SPDX, expected CycloneDX',
      '✖ php nodocker: syft failed (exit null): spawn docker ENOENT',
      '✖ dotnet nosdk/A.csproj: the .NET SDK (dotnet) not found: https://dotnet.microsoft.com/download',
      '✖ dotnet norestore/B.csproj: dotnet restore failed (exit 1): error NU1101: Unable to find package X',
      '✖ dotnet nolist/C.csproj: dotnet list package gave no report (exit 1): not a project',
    ]);
    for (const p of ['node-syftfails', 'node-notjson', 'node-notcdx', 'php-nodocker'])
      expect(existsSync(join(repo, '.scanboard', 'sbom', `${p}.cdx.json`))).toBe(false);
  });

  it('--out: relative to the repository root, even when started in a subfolder', async () => {
    const repo = tempRepo({
      'scanboard.json': config([{ type: 'node', path: 'apps/my app' }]),
      'apps/my app/package.json': sample('package.json.sample'),
    });
    fakeTools(syft());
    const r = await sbom(join(repo, 'apps'), ['--out', 'out/sboms']);
    expect(r.code).toBe(0);
    const file = join(repo, 'out', 'sboms', 'node-apps-my-app.cdx.json');
    expect(names(file)).toEqual(ALL);
    expect(r.out).toContain(`→ ${join('out', 'sboms', 'node-apps-my-app.cdx.json')}`);
    expect(existsSync(join(repo, '.scanboard'))).toBe(false);
  });

  it('--data-dir (SCANBOARD_DATA_DIR): <it>/sbom', async () => {
    const repo = tempRepo({ 'package.json': sample('package.json.sample') });
    const data = tempDir();
    fakeTools(syft());
    const r = await sbom(repo, [], { SCANBOARD_DATA_DIR: data });
    expect(r.code).toBe(0);
    expect(existsSync(join(data, 'sbom', 'node-root.cdx.json'))).toBe(true);
    expect(existsSync(join(repo, '.scanboard'))).toBe(false);
  });

  it('no project: exit 2, nothing written', async () => {
    const repo = tempRepo({ 'README.md': '# x\n' });
    fakeTools(syft());
    const r = await sbom(repo);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/No project to describe: none detected/);
    expect(dockerCalls()).toEqual([]);
    expect(existsSync(join(repo, '.scanboard'))).toBe(false);
  });

  describe('--upload: to Dependency-Track', () => {
    const dt = (o: object = {}) => JSON.stringify({ dependencyTrack: { url: 'https://dtrack.example.test', tags: ['client-acme'], ...o } });
    const node = { 'package.json': sample('package.json.sample'), 'pnpm-lock.yaml': sample('pnpm-lock.yaml.sample') };
    const KEY = { DEPENDENCYTRACK_API_KEY: 'odt_test' };
    /** The server: each request recorded, the upload answered with `upload`, the token as processed. */
    const server = (upload: () => Response = () => Response.json({ token: 'tok-1' })) => {
      const seen: { url: string; key?: string; form?: Record<string, string> }[] = [];
      vi.stubGlobal('fetch', async (input: string | URL, init: RequestInit = {}) => {
        const url = String(input);
        const form =
          init.body instanceof FormData
            ? Object.fromEntries([...init.body.entries()].map(([k, v]) => [k, typeof v === 'string' ? v : 'FILE']))
            : undefined;
        seen.push({ url, key: (init.headers as Record<string, string> | undefined)?.['X-Api-Key'], form });
        if (url.endsWith('/api/v1/bom')) return upload();
        if (url.includes('/api/v1/event/token/')) return Response.json({ processing: false });
        return new Response('', { status: 404 });
      });
      return seen;
    };
    afterEach(() => vi.unstubAllGlobals());

    it("each SBOM sent once written: named after the repository's folder, the branch its version, the tags", async () => {
      const repo = tempRepo({ ...node, 'scanboard.json': dt() });
      fakeTools(syft());
      const seen = server();
      const r = await sbom(repo, ['--upload'], KEY);
      expect(r.code).toBe(0);
      expect(seen.map((x) => x.url)).toEqual([
        'https://dtrack.example.test/api/v1/bom',
        'https://dtrack.example.test/api/v1/event/token/tok-1',
      ]);
      expect(seen.every((x) => x.key === 'odt_test')).toBe(true);
      expect(seen[0].form).toEqual({
        autoCreate: 'true',
        projectName: basename(repo),
        projectVersion: 'main',
        projectTags: 'scanboard,client-acme',
        isLatest: 'true',
        bom: 'FILE',
      });
      expect(r.out).toBe(
        `✔ node .: 2 components (production per pnpm-lock.yaml) → ${join('.scanboard', 'sbom', 'node-root.cdx.json')}\n  ↑ Dependency-Track: "${basename(repo)}" main (latest), processed`,
      );
      expect(r.out).not.toMatch(/odt_test/);
    });

    it('checked before any SBOM is made: the setting, the key, a branch', async () => {
      const without = tempRepo(node);
      fakeTools(syft());
      server();
      const a = await sbom(without, ['--upload'], KEY);
      expect(a.code).toBe(2);
      expect(a.err).toMatch(/^--upload: no "dependencyTrack" in scanboard\.json/);
      const noKey = tempRepo({ ...node, 'scanboard.json': dt() });
      const b = await sbom(noKey, ['--upload'], { DEPENDENCYTRACK_API_KEY: undefined });
      expect(b.code).toBe(2);
      expect(b.err).toMatch(/^--upload: DEPENDENCYTRACK_API_KEY isn't set \(in the environment, \.env\.local or \.env\)/);
      expect(dockerCalls()).toEqual([]);
      // the key from .env, as the Semgrep token is
      const fromEnvFile = tempRepo({ ...node, 'scanboard.json': dt(), '.env': 'DEPENDENCYTRACK_API_KEY=odt_file\n' });
      const seen = server();
      expect((await sbom(fromEnvFile, ['--upload'], { DEPENDENCYTRACK_API_KEY: undefined })).code).toBe(0);
      expect(seen[0].key).toBe('odt_file');
    });

    it('refused: said for that project, the SBOM still written; exit 2', async () => {
      const repo = tempRepo({ ...node, 'scanboard.json': dt({ parent: 'Acme' }) });
      fakeTools(syft());
      const seen = server(() => new Response('The parent component could not be found.', { status: 404 }));
      const r = await sbom(repo, ['--upload'], KEY);
      expect(r.code).toBe(2);
      expect(seen[0].form?.parentName).toBe('Acme');
      expect(r.err).toBe(
        `✖ node .: not sent to Dependency-Track as "${basename(repo)}" main (latest): Dependency-Track answered 404: The parent component could not be found.`,
      );
      expect(existsSync(join(repo, '.scanboard', 'sbom', 'node-root.cdx.json'))).toBe(true);
    });
  });

  it('--help, an unknown option, a broken config', async () => {
    const repo = tempRepo({ 'package.json': '{}' });
    fakeTools(syft());
    const help = await sbom(repo, ['--help']);
    expect(help.code).toBe(0);
    expect(help.out).toMatch(/^Usage: scanboard sbom \[--out <folder>\] \[--upload\]\n\n {2}A CycloneDX 1\.6 SBOM/);

    const bad = await sbom(repo, ['--format', 'spdx']);
    expect(bad.code).toBe(2);
    expect(bad.err).toMatch(/Unknown option '--format'[\s\S]*Usage: scanboard sbom/);

    const broken = tempRepo({ 'scanboard.json': JSON.stringify({ projects: 'all' }) });
    const b = await sbom(broken);
    expect(b.code).toBe(2);
    expect(b.err).toMatch(/"projects" must be a list/);
    expect(dockerCalls()).toEqual([]);
  });
});
