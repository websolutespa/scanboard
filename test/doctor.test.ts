/**
 * `scanboard doctor` (src/doctor.mts), run in a temporary repository with every tool faked (test/harness.mts): what
 * it reports for each tool present, missing or too old, per project type, for the image and CodeQL, and its exit code.
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { SONAR_SCANNER_IMAGE, SONAR_SCANNER_VERSION, SONARQUBE_IMAGE } from '../src/sonarqube-server.mjs';
import { fakeTools, runScript, tempDir, tempRepo, tool, type Handler } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

/** Every tool present and recent; `more` first, so a test can answer one differently. */
const allTools = (...more: Handler[]): Handler[] => [
  ...more,
  tool('pnpm', { stdout: '10.12.1' }),
  tool('npm', { stdout: '10.9.2' }),
  tool('yarn', { stdout: '4.9.2' }),
  tool('bun', { stdout: '1.2.18' }),
  tool('uv', { stdout: 'uv 0.8.0' }),
  tool('pip-audit', { stdout: 'pip-audit 2.9.0' }),
  tool('dotnet', { stdout: '9.0.100' }),
  tool('composer', { stdout: 'Composer version 2.8.10 2025-07-01' }),
  tool('docker', { stdout: '28.3.0' }, (a) => a[0] === 'version'),
  tool('docker', { stdout: 'version: v1.18.0 (go1.24)' }, (a) => a[0] === 'scout'),
  tool('docker', { stdout: '2026-12-01T10:00:00Z' }, (a) => a[0] === 'volume'),
  tool('docker', { stdout: '2026-12-02T10:00:00Z' }, (a) => a[0] === 'image' && a[2] === 'web:latest'),
  tool('docker', { status: 1 }, (a) => a[0] === 'image'),
  tool('gitleaks', { stdout: '8.30.1' }),
  tool('codeql', { stdout: '2.23.0' }),
];

/** doctor in `cwd`, CodeQL looked for nowhere real: CODEQL unset, LOCALAPPDATA and HOME empty folders. */
const doctor = (cwd: string, env: Record<string, string | undefined> = {}) => {
  const home = tempDir();
  return runScript('doctor', {
    cwd,
    argv: ['doctor'],
    env: {
      CODEQL: undefined,
      LOCALAPPDATA: home,
      HOME: home,
      SEMGREP_APP_TOKEN: undefined,
      DEPENDENCYTRACK_API_KEY: undefined,
      SCANBOARD_DATA_DIR: undefined,
      ...env,
    },
  });
};
/** doctor's lines about what (its label, exact), joined. */
const line = (out: string, what: string) =>
  out
    .split('\n')
    .filter((l) => l.slice(2).split(/\s{2,}/)[0] === what.trim())
    .join('\n');
/** The warn and fail lines: none when doctor says Ready. */
const problems = (out: string) => out.split('\n').filter((l) => /^[⚠✖] /.test(l));

const config = (o: object) => JSON.stringify({ $schema: './scanboard.schema.json', ...o });

describe('scanboard doctor', () => {
  it('everything there: ready, exit 0', async () => {
    const repo = tempRepo({
      'scanboard.json': config({ projects: [{ type: 'node', path: '.' }], image: { name: 'web:latest' } }),
      'pnpm-lock.yaml': "lockfileVersion: '9.0'\n",
      'package.json': '{}',
      Dockerfile: 'FROM node:24-alpine\n',
      '.gitignore': '/.scanboard/\n',
    });
    fakeTools(...allTools());
    const r = await doctor(repo, { CODEQL: join(tempDir(), 'codeql', 'codeql') });
    // first, the version the lines are about
    expect(r.out.split('\n')[0]).toMatch(/^✔ scanboard +\d+\.\d+\.\d+$/);
    expect(line(r.out, 'config')).toMatch(/✔ config +scanboard.json valid/);
    expect(line(r.out, 'data folder')).toMatch(/\.scanboard\/ is git-ignored/);
    expect(line(r.out, 'projects')).toMatch(/node \.$/);
    expect(line(r.out, 'pnpm')).toMatch(/✔ pnpm +10\.12\.1/);
    expect(line(r.out, 'docker ')).toMatch(/engine 28\.3\.0/);
    expect(line(r.out, 'docker scout')).toMatch(/version v1\.18\.0/);
    expect(line(r.out, 'trivy')).toMatch(/✔ trivy +\d+\.\d+\.\d+, its image pinned by digest; database in the Docker volume/);
    expect(line(r.out, 'image')).toMatch(/web:latest built/);
    expect(line(r.out, 'gitleaks')).toMatch(/8\.30\.1/);
    expect(line(r.out, 'codeql ')).toMatch(/2\.23\.0 \(/);
    expect(line(r.out, 'codeql licence')).toMatch(/OSI-approved/);
    expect(line(r.out, 'eol')).toMatch(/downloaded at the first run/);
    expect(line(r.out, 'libraries')).toMatch(
      /retire\.js signatures: downloaded at the first audit with scripts or pages to read \(about 650 KB; nothing about the project is sent\)/,
    );
    // Trivy's image not there yet (every other image inspect fails here)
    expect(line(r.out, 'iac')).toMatch(
      /✔ iac +Trivy \d+\.\d+\.\d+, its image pinned by digest \(pulled at the first run, about 260 MB\); its built-in checks, run without network$/,
    );
  });

  it('nothing installed: what each configured check misses, exit 1', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n", Dockerfile: 'FROM node:24\n' });
    fakeTools(); // every tool but git: not found
    const r = await doctor(repo);
    expect(r.code).toBe(1);
    expect(line(r.out, 'config')).toMatch(/no scanboard.json: defaults/);
    expect(line(r.out, 'data folder')).toMatch(/✖ .*not git-ignored: add \/\.scanboard\/ to \.gitignore/);
    expect(line(r.out, 'projects')).toMatch(/detected/);
    expect(line(r.out, 'pnpm')).toMatch(/✖ .*the audit check needs it/);
    expect(line(r.out, 'docker ')).toMatch(/⚠ .*not running or not installed: image, secrets, iac, semgrep, sonarqube skipped/);
    expect(line(r.out, 'gitleaks')).toMatch(/⚠ .*secrets check is skipped/);
    expect(line(r.out, 'codeql ')).toMatch(/⚠ .*CodeQL CLI not found/);
    expect(r.out).toMatch(/\d+ thing\(s\) to look at/);
  });

  it('a config that is not valid: the problem, and the tool checks with the defaults', async () => {
    const repo = tempRepo({ 'scanboard.json': '{ "dataDirr": "x" }' });
    fakeTools(...allTools());
    const r = await doctor(repo);
    expect(line(r.out, 'config')).toMatch(/✖ config +.*unknown setting "dataDirr"/);
    expect(r.code).toBe(1);
  });

  it('projects of every kind: the tool each needs, too old or missing', async () => {
    const repo = tempRepo({
      'scanboard.json': config({
        checks: ['audit', 'codeql', 'secrets'],
        projects: [
          { type: 'node', path: 'npm-app' },
          { type: 'node', path: 'yarn-app' },
          { type: 'node', path: 'bun-app' },
          { type: 'node', path: 'bare' },
          { type: 'python', path: 'py' },
          { type: 'dotnet', path: 'api/Api.csproj' },
          { type: 'php', path: 'php' },
        ],
      }),
      'npm-app/package.json': '{}',
      'npm-app/package-lock.json': '{}',
      'yarn-app/package.json': '{}',
      'yarn-app/yarn.lock': '__metadata:\n  version: 8\n',
      'bun-app/package.json': '{}',
      'bun-app/bun.lockb': '',
      'bare/package.json': '{}',
      'py/pyproject.toml': '[project]\nname = "x"\n',
      'api/Api.csproj': '<Project />',
      'php/composer.json': '{}',
    });
    fakeTools(
      tool('npm', { stdout: '6.14.0' }),
      tool('yarn', { stdout: '1.22.22' }),
      tool('bun', { stdout: '1.1.0' }),
      tool('dotnet', { stdout: '6.0.400' }),
      tool('composer', { stdout: 'Composer version 2.2.0' }),
    );
    const r = await doctor(repo);
    expect(line(r.out, 'pnpm')).toMatch(/not needed, no pnpm project/);
    expect(line(r.out, 'npm')).toMatch(/✖ npm +6\.14\.0: the audit check needs npm 7 or later/);
    expect(line(r.out, 'yarn')).toMatch(/yarn\.lock is for yarn 2 or later, but yarn 1\.22\.22 runs there/);
    expect(line(r.out, 'bun')).toMatch(/1\.1\.0: the audit check needs bun 1\.2\.15 or later/);
    expect(r.out).toMatch(/lockfile +node bare: none/);
    expect(r.out).toMatch(/lockfile +node bun-app: bun\.lockb/);
    expect(line(r.out, 'uv')).toMatch(/⚠ uv +not found: the python projects aren't audited/);
    expect(line(r.out, 'pip-audit')).toMatch(/not found/);
    expect(line(r.out, 'dotnet')).toMatch(/SDK 6\.0\.400: scanboard needs 8 or later/);
    expect(line(r.out, 'composer')).toMatch(/2\.2\.0: scanboard needs 2\.6 or later/);
    expect(r.out).toMatch(/lockfile +php php: no composer\.lock/);
    expect(r.out).toMatch(/CodeQL has no PHP analysis/);
    expect(line(r.out, 'eol')).toMatch(/ℹ eol +not in "checks"/);
    expect(line(r.out, 'iac')).toMatch(/ℹ iac +not in "checks" in scanboard\.json: add "iac"/);
    expect(line(r.out, 'docker ')).toMatch(/not needed by the configured checks/);
    expect(line(r.out, 'image')).toMatch(/not used: no Dockerfile/);
    expect(r.code).toBe(1);
  });

  it('the same tools, recent enough: ok', async () => {
    const repo = tempRepo({
      'scanboard.json': config({
        checks: ['audit'],
        projects: [
          { type: 'node', path: 'npm-app' },
          { type: 'node', path: 'yarn-app' },
          { type: 'node', path: 'bun-app' },
          { type: 'python', path: 'py' },
          { type: 'dotnet', path: 'api/Api.csproj' },
          { type: 'php', path: 'php' },
        ],
      }),
      'npm-app/package.json': '{}',
      'npm-app/package-lock.json': '{}',
      'yarn-app/package.json': '{}',
      'yarn-app/yarn.lock': '__metadata:\n',
      'bun-app/package.json': '{}',
      'bun-app/bun.lock': '{}',
      'py/pyproject.toml': '[project]\nname = "x"\n',
      'api/Api.csproj': '<Project />',
      'php/composer.json': '{}',
      'php/composer.lock': '{}',
      '.gitignore': '/.scanboard/\n',
    });
    fakeTools(...allTools());
    const r = await doctor(repo);
    expect(line(r.out, 'npm')).toMatch(/✔ npm +10\.9\.2/);
    expect(line(r.out, 'yarn')).toMatch(/✔ yarn +4\.9\.2 \(node yarn-app\)/);
    expect(line(r.out, 'bun')).toMatch(/✔ bun +1\.2\.18/);
    expect(line(r.out, 'uv')).toMatch(/✔ uv +uv 0\.8\.0/);
    expect(line(r.out, 'dotnet')).toMatch(/✔ dotnet +SDK 9\.0\.100/);
    expect(line(r.out, 'composer')).toMatch(/✔ composer +Composer 2\.8\.10/);
    expect(line(r.out, 'gitleaks')).toMatch(/8\.30\.1/);
    expect(problems(r.out)).toEqual([]);
    expect(r.code).toBe(0);
  });

  it('the image: no Scout plugin (Trivy alone), no Dockerfile, not built, the legacy tag, the Trivy cache', async () => {
    const repo = tempRepo({ 'scanboard.json': config({ checks: ['image', 'secrets'] }), '.gitignore': '/.scanboard/\n' });
    fakeTools(
      tool('docker', { status: 1 }, (a) => a[0] === 'scout' || a[0] === 'volume' || a[0] === 'image'),
      ...allTools(),
    );
    const r = await doctor(repo);
    // Trivy still runs: a note, not a warning
    expect(line(r.out, 'docker scout')).toMatch(/ℹ docker scout +plugin missing: the image check runs Trivy alone, a partial result/);
    expect(line(r.out, 'trivy')).toMatch(/database downloaded at the first run/);
    expect(line(r.out, 'image')).toMatch(/image is in "checks" but there's no Dockerfile/);

    // Scout alone, missing: the check is skipped; Trivy alone: nothing to say about Scout
    writeFileSync(join(repo, 'scanboard.json'), config({ checks: ['image'], imageScanners: ['scout'] }));
    const scoutOnly = await doctor(repo);
    expect(line(scoutOnly.out, 'docker scout')).toMatch(/⚠ docker scout +plugin missing: the image check is skipped/);
    expect(line(scoutOnly.out, 'trivy')).toBe('');
    writeFileSync(join(repo, 'scanboard.json'), config({ checks: ['image', 'secrets'], imageScanners: ['trivy'] }));
    expect(line((await doctor(repo)).out, 'docker scout')).toBe('');

    // a Dockerfile, the image not built yet
    writeFileSync(join(repo, 'Dockerfile'), 'FROM node:24\n');
    const name = `${repo.split(/[\\/]/).pop()!.toLowerCase()}`;
    fakeTools(
      tool('docker', { status: 1 }, (a) => a[0] === 'image'),
      ...allTools(),
    );
    expect(line((await doctor(repo)).out, 'image')).toMatch(/not built yet: scanboard --build builds it/);

    // only the tag scanboard used before 0.7
    fakeTools(
      tool('docker', { stdout: 'sha256:1' }, (a) => a[0] === 'image' && a[2] === `${name}:local`),
      tool('docker', { stdout: '2026-12-02T10:00:00Z' }, (a) => a[0] === 'image' && a[2] === `${name}:local` && a.includes('{{.Created}}')),
      tool('docker', { status: 1 }, (a) => a[0] === 'image'),
      ...allTools(),
    );
    const legacy = await doctor(repo);
    expect(line(legacy.out, 'image')).toMatch(
      new RegExp(`${name}:local built .*no ${name}:latest; the next scanboard --build tags that one`),
    );
    expect(line(legacy.out, 'trivy')).toMatch(/database in the Docker volume/);
  });

  it('several images: a line each, built, not built, or without its Dockerfile', async () => {
    const repo = tempRepo({
      'scanboard.json': config({
        checks: ['image'],
        image: [
          { name: 'web:1', dockerfile: 'src/web/Dockerfile' },
          { name: 'worker:1', context: 'src/worker' },
          { name: 'api:1', context: 'src/api' },
        ],
      }),
      'src/web/Dockerfile': 'FROM node:24\n',
      'src/worker/Dockerfile': 'FROM node:24\n',
      '.gitignore': '/.scanboard/\n',
    });
    fakeTools(
      tool('docker', { stdout: '2026-12-02T10:00:00Z' }, (a) => a[0] === 'image' && a[2] === 'web:1'),
      tool('docker', { status: 1 }, (a) => a[0] === 'image'),
      ...allTools(),
    );
    const r = await doctor(repo);
    const lines = r.out.split('\n').filter((l) => l.slice(2).startsWith('image '));
    expect(lines).toEqual([
      expect.stringMatching(/^✔ image +web:1 built /),
      expect.stringMatching(/^⚠ image +worker:1 not built yet: scanboard --build builds it$/),
      expect.stringMatching(/^⚠ image +api:1: there's no src\/api\/Dockerfile to build it: set its context or dockerfile in "image"$/),
    ]);
  });

  it('projects configured but changed since: the drift', async () => {
    const repo = tempRepo({
      'scanboard.json': config({ projects: [{ type: 'node', path: 'gone' }] }),
      'web/package.json': '{}',
      '.gitignore': '/.scanboard/\n',
    });
    fakeTools(...allTools());
    const r = await doctor(repo);
    expect(line(r.out, 'projects')).toMatch(/⚠ .*not in the config: node web; no longer found: node gone/);
  });

  it('$schema: a note with the line to use', async () => {
    const repo = tempRepo({
      'scanboard.json': JSON.stringify({ $schema: 'https://unpkg.com/@websolutespa/scanboard@0.1.0/scanboard.schema.json' }),
      '.gitignore': '/.scanboard/\n',
    });
    fakeTools(...allTools());
    const r = await doctor(repo);
    expect(r.out).toMatch(/ℹ schema +scanboard.json: "\$schema" is pinned to 0\.1\.0/);
    // none: what to add; no file at all (the defaults): nothing to say
    writeFileSync(join(repo, 'scanboard.json'), JSON.stringify({ suppressions: [] }));
    expect((await doctor(repo)).out).toMatch(/ℹ schema +scanboard\.json: no "\$schema"/);
    rmSync(join(repo, 'scanboard.json'));
    expect((await doctor(repo)).out).not.toMatch(/schema/);
  });

  it('--data-dir outside the project: nothing to git-ignore', async () => {
    const repo = tempRepo({});
    const out = tempDir();
    fakeTools(...allTools());
    const r = await doctor(repo, { SCANBOARD_DATA_DIR: out });
    expect(line(r.out, 'data folder')).toMatch(/outside the project \(--data-dir or --tmp\): nothing to git-ignore/);
  });

  it('Dependency-Track: the server asked its version, the key looked for, plain http warned; never the key', async () => {
    const dt = (url: string) => config({ dependencyTrack: { url } });
    fakeTools(...allTools());
    let up = true;
    vi.stubGlobal('fetch', async (input: string | URL) => {
      if (!up) throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
      expect(String(input)).toMatch(/\/api\/version$/);
      return Response.json({ version: '4.14.8' });
    });
    try {
      const keyed = tempRepo({ 'scanboard.json': dt('https://dtrack.example.test'), '.env.local': 'DEPENDENCYTRACK_API_KEY=odt_secret\n' });
      const ok = await doctor(keyed);
      expect(line(ok.out, 'dependency-track')).toBe(
        '✔ dependency-track  4.14.8 at https://dtrack.example.test, key set (in .env.local): scanboard sbom --upload sends the SBOMs',
      );
      expect(ok.out).not.toMatch(/odt_secret/);
      const http = tempRepo({ 'scanboard.json': dt('http://dtrack.internal:8081'), '.env': 'DEPENDENCYTRACK_API_KEY=k\n' });
      expect(line((await doctor(http)).out, 'dependency-track')).toMatch(
        /^⚠ .*; plain http: the key and the SBOMs cross the network unencrypted$/,
      );
      const local = tempRepo({ 'scanboard.json': dt('http://localhost:8080'), '.env': 'DEPENDENCYTRACK_API_KEY=k\n' });
      expect(line((await doctor(local)).out, 'dependency-track')).toMatch(/^✔ /);
      const keyless = tempRepo({ 'scanboard.json': dt('https://dtrack.example.test') });
      expect(line((await doctor(keyless, { DEPENDENCYTRACK_API_KEY: undefined })).out, 'dependency-track')).toMatch(
        /^⚠ .*4\.14\.8 at https:\/\/dtrack\.example\.test; DEPENDENCYTRACK_API_KEY not set \(environment, \.env\.local or \.env\): sbom --upload needs it$/,
      );
      up = false;
      expect(line((await doctor(keyed)).out, 'dependency-track')).toMatch(
        /^⚠ .*https:\/\/dtrack\.example\.test: dtrack\.example\.test unreachable \(ENOTFOUND\); sbom --upload can't send until then$/,
      );
      // not configured: no line, no request
      expect(line((await doctor(tempRepo({ 'README.md': '# x\n' }))).out, 'dependency-track')).toBe('');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('the Semgrep token: where it is set, never its value', async () => {
    const repo = tempRepo({ '.env.local': 'SEMGREP_APP_TOKEN=abc\n' });
    fakeTools(...allTools());
    expect(line((await doctor(repo)).out, 'semgrep token')).toBe('✔ semgrep token   set (in .env.local)');
    expect(line((await doctor(repo, { SEMGREP_APP_TOKEN: 'x' })).out, 'semgrep token')).toMatch(/set \(in the environment\)$/);
    expect((await doctor(repo)).out).not.toMatch(/abc/);
  });

  it('CodeQL: a crowded install folder, one that does not start, none needed', async () => {
    const parent = tempDir();
    for (const n of ['a', 'b', 'c', 'd', 'codeql']) mkdirSync(join(parent, n));
    const repo = tempRepo({ 'package.json': '{}', '.gitignore': '/.scanboard/\n' });
    fakeTools(...allTools());
    expect(line((await doctor(repo, { CODEQL: join(parent, 'codeql', 'codeql') })).out, 'codeql ')).toMatch(/⚠ .*holds 4 other entries/);

    fakeTools(tool('codeql', { status: 1, stderr: 'broken install\nmore' }), ...allTools());
    expect(line((await doctor(repo, { CODEQL: join(repo, 'cq', 'codeql') })).out, 'codeql ')).toMatch(/✖ .*doesn't start: broken install$/);

    // a found install on Windows (where.exe) or elsewhere (which), or none and not needed
    const noCodeql = tempRepo({ 'scanboard.json': config({ checks: ['audit'] }), '.gitignore': '/.scanboard/\n' });
    fakeTools(...allTools());
    expect(line((await doctor(noCodeql)).out, 'codeql ')).toMatch(/not needed, codeql isn't in "checks"/);
    const php = tempRepo({ 'scanboard.json': config({ projects: [{ type: 'php', path: '.' }] }), '.gitignore': '/.scanboard/\n' });
    expect(line((await doctor(php)).out, 'codeql ')).toMatch(/no project in a language it analyzes here/);
  });

  it('eol: the catalogue already downloaded', async () => {
    const repo = tempRepo({ '.gitignore': '/.scanboard/\n' });
    mkdirSync(join(repo, '.scanboard', 'security'), { recursive: true });
    writeFileSync(join(repo, '.scanboard', 'security', 'eol-catalogue.json'), JSON.stringify({ fetchedAt: Date.UTC(2026, 11, 1) }));
    writeFileSync(join(repo, 'scanboard.json'), config({}));
    fakeTools(...allTools());
    expect(line((await doctor(repo)).out, 'eol')).toMatch(/endoflife\.date catalogue of 2026-12-01/);
  });

  it("audit's front-end libraries: the signatures already downloaded", async () => {
    const repo = tempRepo({ '.gitignore': '/.scanboard/\n' });
    mkdirSync(join(repo, '.scanboard', 'security'), { recursive: true });
    writeFileSync(join(repo, '.scanboard', 'security', 'libraries-signatures.json'), JSON.stringify({ fetchedAt: Date.UTC(2026, 11, 17) }));
    writeFileSync(join(repo, 'scanboard.json'), config({}));
    fakeTools(...allTools());
    expect(line((await doctor(repo)).out, 'libraries')).toMatch(/retire\.js signatures of 2026-12-17 \(downloaded again after a day\)/);
  });

  it('sonarqube: only when in "checks"; Docker memory, the images, the server state', async () => {
    const repo = tempRepo({ '.gitignore': '/.scanboard/\n', 'scanboard.json': config({ checks: ['sonarqube'] }) });
    const gib = (n: number) => String(n * 1024 ** 3);
    const container = (running: boolean, image: string) =>
      tool(
        'docker',
        { stdout: `${running} ${JSON.stringify({ 'scanboard.image': image, 'scanboard.password': 'p' })}` },
        (a) => a[0] === 'container',
      );
    const has = (image: string) => tool('docker', { stdout: 'sha256:1' }, (a) => a[0] === 'image' && a[2] === image);

    // first time: nothing pulled, no server; plenty of memory
    fakeTools(
      tool('docker', { stdout: gib(16) }, (a) => a[0] === 'info'),
      ...allTools(),
    );
    let r = await doctor(repo);
    expect(line(r.out, 'docker memory')).toMatch(/^✔ docker memory +16\.0 GB$/);
    expect(line(r.out, 'sonarqube')).toMatch(
      /created at the first scan .*downloaded at the first scan: the server, 2\.4 GB, the scanner's Node\.js, 0\.3 GB, the scanner, 60 MB$/,
    );
    expect(problems(r.out)).toEqual([]);

    // all there, stopped; 5 GB: a note
    const scanner = join(repo, '.scanboard', 'sonarqube', `scanner-cli-${SONAR_SCANNER_VERSION}-arm64`, 'bin');
    mkdirSync(scanner, { recursive: true });
    writeFileSync(join(scanner, 'sonar-scanner'), '');
    fakeTools(
      tool('docker', { stdout: gib(5) }, (a) => a[0] === 'info'),
      has(SONARQUBE_IMAGE),
      has(SONAR_SCANNER_IMAGE),
      container(false, SONARQUBE_IMAGE),
      ...allTools(),
    );
    r = await doctor(repo);
    expect(line(r.out, 'docker memory')).toMatch(/^ℹ .*5\.0 GB: enough for SonarQube, tight/);
    expect(line(r.out, 'sonarqube')).toMatch(/scanboard-sonarqube stopped: each scan starts it, and stops it after$/);

    // running; 3 GB: a warning
    fakeTools(
      tool('docker', { stdout: gib(3) }, (a) => a[0] === 'info'),
      container(true, SONARQUBE_IMAGE),
      ...allTools(),
    );
    r = await doctor(repo);
    expect(line(r.out, 'docker memory')).toMatch(/^⚠ .*3\.0 GB: too little/);
    expect(line(r.out, 'sonarqube')).toMatch(/running, holding about 2 GiB .*--stop stops it/);
    expect(r.code).toBe(1);

    // from another SonarQube; Docker's memory unknown: no line
    fakeTools(container(false, 'sonarqube:older'), ...allTools());
    r = await doctor(repo);
    expect(line(r.out, 'sonarqube')).toMatch(/comes from another SonarQube: the next scan recreates it/);
    expect(line(r.out, 'docker memory')).toBe('');

    // Docker down: sonarqube among what it skips
    fakeTools(tool('docker', { status: 1 }), ...allTools());
    expect(line((await doctor(repo)).out, 'docker ')).toMatch(/not running or not installed: sonarqube skipped/);
  });

  it('sonarqube with dotnet projects: the SDK needed, and a note that they are built', async () => {
    const repo = tempRepo({
      '.gitignore': '/.scanboard/\n',
      'scanboard.json': config({ checks: ['sonarqube'], projects: [{ type: 'dotnet', path: 'Api.slnx' }] }),
      'Api.slnx': '<Solution />',
    });
    fakeTools(...allTools());
    let r = await doctor(repo);
    expect(line(r.out, 'dotnet')).toMatch(/✔ dotnet +SDK 9\.0\.100/);
    expect(line(r.out, 'sonarqube c#')).toMatch(
      /^ℹ .*built for it, from a copy in the data folder, by SonarScanner for \.NET \d+\.\d+\.\d+/,
    );

    fakeTools(tool('dotnet', { status: 1 }), ...allTools());
    r = await doctor(repo);
    expect(line(r.out, 'dotnet')).toMatch(/⚠ dotnet +not found: SonarQube doesn't analyze their C# until then/);
  });
});
