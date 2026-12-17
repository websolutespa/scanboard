/**
 * `scanboard init` (src/init.mts), run in temporary repositories with docker faked (test/harness.mts): the files it
 * writes and their content, what it leaves alone when they already exist, what it prints and its exit code.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { calls, fakeTools, runScript, tempRepo, tool, type Handler } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const VERSION = (JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')) as { version: string }).version;
const UNPKG = `https://unpkg.com/@websolutespa/scanboard@${VERSION}`;
const NPX = `npx -y @websolutespa/scanboard@${VERSION}`;

/** init in `cwd` with these flags, SCANBOARD_DATA_DIR unset. */
const init = (cwd: string, ...flags: string[]) =>
  runScript('init', { cwd, argv: ['init', ...flags], env: { SCANBOARD_DATA_DIR: undefined } });

const text = (repo: string, f: string) => readFileSync(join(repo, f), 'utf8');
const json = (repo: string, f: string) => JSON.parse(text(repo, f)) as Record<string, unknown>;

/** docker installed, with (or without) the Scout plugin. */
const docker = (scout: boolean): Handler[] => [
  tool('docker', { stdout: 'Docker version 28.3.0' }, (a) => a[0] === '--version'),
  tool('docker', scout ? { stdout: 'version: v1.18.0' } : { status: 1 }, (a) => a[0] === 'scout'),
];

/** a repository where scanboard is installed as a dev dependency (node_modules git-ignored, as usual). */
const installed = (files: Record<string, string> = {}) => {
  const repo = tempRepo({ '.gitignore': 'node_modules/\n', 'package.json': '{\n  "name": "app"\n}\n', ...files });
  mkdirSync(join(repo, 'node_modules', '@websolutespa', 'scanboard'), { recursive: true });
  writeFileSync(join(repo, 'node_modules', '@websolutespa', 'scanboard', 'package.json'), '{}');
  return repo;
};

describe('scanboard init: arguments', () => {
  it('--help: the usage, exit 0, nothing written', async () => {
    const repo = tempRepo();
    fakeTools();
    const r = await init(repo, '--help');
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/^Usage: scanboard init \[--skill \| --plugin\] \[--data-dir <folder>\]/);
    expect(r.out).toMatch(/default \.scanboard; git-ignored/);
    expect(existsSync(join(repo, 'scanboard.json'))).toBe(false);
  });

  it('an unknown option: the problem and the usage, exit 2', async () => {
    const repo = tempRepo();
    fakeTools();
    const r = await init(repo, '--bogus');
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/--bogus/);
    expect(r.err).toMatch(/Usage: scanboard init/);
    expect(existsSync(join(repo, 'scanboard.json'))).toBe(false);
  });

  it('--skill and --plugin together: exit 2, nothing written', async () => {
    const repo = tempRepo();
    fakeTools();
    const r = await init(repo, '--skill', '--plugin');
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/--skill and --plugin .*choose one/);
    expect(existsSync(join(repo, 'scanboard.json'))).toBe(false);
  });
});

describe('scanboard init: a new repository', () => {
  it('an empty repository: scanboard.json (an empty suppressions list), .gitignore and launch.json; npx commands, unpkg schema', async () => {
    const repo = tempRepo();
    fakeTools();
    const r = await init(repo);
    expect(r.code).toBeUndefined();

    // no Dockerfile: scout left out of "checks"; no project: codeql stays
    expect(json(repo, 'scanboard.json')).toEqual({
      $schema: `${UNPKG}/scanboard.schema.json`,
      dataDir: '.scanboard',
      checks: ['audit', 'eol', 'secrets', 'iac', 'semgrep', 'codeql', 'sonarqube'],
      suppressions: [],
    });
    // the part that grows, last
    expect(Object.keys(json(repo, 'scanboard.json')).at(-1)).toBe('suppressions');
    expect(text(repo, 'scanboard.json')).toMatch(/\n$/);
    // one file: no other scanboard file at the root
    expect(readdirSync(repo).filter((f) => f.startsWith('scanboard'))).toEqual(['scanboard.json']);
    expect(text(repo, '.gitignore')).toBe('\n# scanboard: scanner output (databases, reports)\n/.scanboard/\n');

    const launch = text(repo, '.vscode/launch.json');
    expect(launch).toMatch(/every entry updates the one report \(\.scanboard\/security\/report\.md\)/);
    for (const [name, cmd] of [
      ['security:all', '--build'],
      ['security:audit', 'audit'],
      ['security:scout', 'scout'],
      ['security:secrets', 'secrets'],
      ['security:semgrep', 'semgrep'],
      ['security:codeql', 'codeql'],
      ['security:sonarqube', 'sonarqube'],
      ['security:iac', 'iac'],
    ])
      expect(launch).toContain(
        `"name": "${name}",\n      "type": "node-terminal",\n      "request": "launch",\n      "command": "${NPX} ${cmd}"`,
      );
    expect(launch).not.toMatch(/security:trivy/);

    // docker isn't asked about without a Dockerfile
    expect(calls().some((c) => c.cmd === 'docker')).toBe(false);
    // nothing else written
    expect(existsSync(join(repo, 'package.json'))).toBe(false);
    expect(existsSync(join(repo, '.env.example'))).toBe(false);
    expect(existsSync(join(repo, '.claude'))).toBe(false);

    expect(r.out).toMatch(
      /Done:\n {2}✔ scanboard.json: created \(dataDir \.scanboard; no project detected; no Dockerfile, so scout is left out/,
    );
    expect(r.out).toMatch(/✔ \.gitignore: \/\.scanboard\/ added/);
    expect(r.out).toMatch(/an accepted finding goes in "suppressions", with its reason/);
    expect(r.out).toMatch(/✔ \.vscode\/launch\.json: created with the security entries/);
    expect(r.out).toMatch(/To do:\n {2}• The scanboard-fix skill \(Claude Code\): scanboard init --plugin/);
    expect(r.out).not.toMatch(/package\.json/);
    expect(r.out).toContain(`Next: ${NPX} doctor (checks the tools on this machine), then ${NPX}.`);
  });

  it('run again: nothing to add, every file as it was', async () => {
    const repo = tempRepo();
    fakeTools();
    await init(repo);
    const files = ['scanboard.json', '.gitignore', '.vscode/launch.json'];
    const before = files.map((f) => text(repo, f));
    const r = await init(repo);
    expect(r.code).toBeUndefined();
    expect(files.map((f) => text(repo, f))).toEqual(before);
    expect(r.out).toMatch(/^Nothing to add: the project is set up\./);
    expect(r.out).toMatch(/To do:\n {2}• The scanboard-fix skill/);
  });

  it('--data-dir: the config and .gitignore use that folder', async () => {
    const repo = tempRepo();
    fakeTools();
    const r = await init(repo, '--data-dir', 'out/sec');
    expect(json(repo, 'scanboard.json').dataDir).toBe('out/sec');
    expect(text(repo, '.gitignore')).toMatch(/\n\/out\/sec\/\n$/);
    expect(text(repo, '.vscode/launch.json')).toMatch(/\(out\/sec\/security\/report\.md\)/);
    expect(r.out).toMatch(/dataDir out\/sec;/);
    expect(r.out).toMatch(/\.gitignore: \/out\/sec\/ added/);
  });

  it('a project in a subfolder of the repository: found, the config and its files written at the root', async () => {
    const repo = tempRepo({ 'web/package.json': '{}', 'api/pyproject.toml': '[project]\nname = "x"\n' });
    fakeTools();
    const r = await init(join(repo, 'web'));
    const config = json(repo, 'scanboard.json');
    expect(config.projects).toEqual(
      expect.arrayContaining([
        { type: 'node', path: 'web' },
        { type: 'python', path: 'api' },
      ]),
    );
    expect(existsSync(join(repo, 'web', 'scanboard.json'))).toBe(false);
    expect(r.out).toMatch(/projects (node web|python api), /);
    // a package.json only below the root: no advice about the root's
    expect(r.out).not.toMatch(/To run scanboard as/);
  });
});

describe('scanboard init: the checks it starts with', () => {
  it('a Dockerfile, docker and its Scout plugin: every default check, no "checks" written', async () => {
    const repo = tempRepo({ Dockerfile: 'FROM node:24\n' });
    fakeTools(...docker(true));
    const r = await init(repo);
    expect(json(repo, 'scanboard.json')).not.toHaveProperty('checks');
    expect(text(repo, '.vscode/launch.json')).toMatch(/"name": "security:scout"/);
    expect(r.out).not.toMatch(/no Dockerfile|trivy/);
  });

  it('a Dockerfile, docker without Scout: trivy in place of scout, and its VS Code entry', async () => {
    const repo = tempRepo({ Dockerfile: 'FROM node:24\n' });
    fakeTools(...docker(false));
    const r = await init(repo);
    expect(json(repo, 'scanboard.json').checks).toEqual(['audit', 'eol', 'trivy', 'secrets', 'iac', 'semgrep', 'codeql', 'sonarqube']);
    const launch = text(repo, '.vscode/launch.json');
    expect(launch).toMatch(/"name": "security:trivy",[\s\S]*"command": "npx -y @websolutespa\/scanboard@[^"]+ trivy"/);
    expect(launch).not.toMatch(/security:scout/);
    expect(r.out).toMatch(/no Docker Scout plugin, so trivy reads the image instead/);
  });

  it('a Dockerfile and no docker at all: scout kept (doctor tells what is missing)', async () => {
    const repo = tempRepo({ Dockerfile: 'FROM node:24\n' });
    fakeTools();
    await init(repo);
    expect(json(repo, 'scanboard.json')).not.toHaveProperty('checks');
    expect(
      calls()
        .filter((c) => c.cmd === 'docker')
        .map((c) => c.args),
    ).toEqual([['--version']]);
  });

  it('only PHP: codeql left out, said why', async () => {
    const repo = tempRepo({ 'composer.json': '{}', Dockerfile: 'FROM php:8\n' });
    fakeTools(...docker(true));
    const r = await init(repo);
    const config = json(repo, 'scanboard.json');
    expect(config.projects).toEqual([{ type: 'php', path: '.' }]);
    expect(config.checks).toEqual(['audit', 'eol', 'scout', 'secrets', 'iac', 'semgrep', 'sonarqube']);
    expect(r.out).toMatch(/CodeQL has no PHP, so codeql is left out of "checks" \(Semgrep covers PHP\)/);
  });

  it('only PHP, with GitHub Actions workflows: codeql stays, for them', async () => {
    const repo = tempRepo({ 'composer.json': '{}', Dockerfile: 'FROM php:8\n', '.github/workflows/ci.yml': 'on: push\n' });
    fakeTools(...docker(true));
    const r = await init(repo);
    expect(json(repo, 'scanboard.json').checks).toBeUndefined(); // all the defaults
    expect(r.out).not.toMatch(/CodeQL has no PHP/);
  });
});

describe('scanboard init: files that already exist', () => {
  it('a config of its own: kept, its dataDir used; an existing .gitignore extended (CRLF, no final newline)', async () => {
    const config = '{ "dataDir": "sec-out", "checks": ["audit"] }';
    const repo = tempRepo({ 'scanboard.json': config, '.gitignore': 'dist\r\nnode_modules' });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, 'scanboard.json')).toBe(config);
    expect(text(repo, '.gitignore')).toBe('dist\r\nnode_modules\r\n\r\n# scanboard: scanner output (databases, reports)\r\n/sec-out/\r\n');
    expect(r.out).not.toMatch(/scanboard.json: created/);
  });

  it('the data folder already git-ignored: .gitignore untouched', async () => {
    const repo = tempRepo({ '.gitignore': '.scanboard\n' });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, '.gitignore')).toBe('.scanboard\n');
    expect(r.out).not.toMatch(/\.gitignore:/);
  });

  it('a config that is not valid JSON: the problem, exit 2, nothing else written', async () => {
    const repo = tempRepo({ 'scanboard.json': '{ "dataDir": ' });
    fakeTools();
    const r = await init(repo);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/scanboard.json is not valid JSON/);
    expect(text(repo, 'scanboard.json')).toBe('{ "dataDir": ');
    expect(existsSync(join(repo, '.gitignore'))).toBe(false);
  });

  it('a scanboard.json without "suppressions": left as it is, none added', async () => {
    const own = '{"checks":["audit"]}';
    const repo = tempRepo({ 'scanboard.json': own });
    fakeTools();
    const r = await init(repo);
    expect(r.code).toBeUndefined();
    expect(text(repo, 'scanboard.json')).toBe(own);
  });

  it('.env.example: the token documented once, after what is there (CRLF kept)', async () => {
    const repo = tempRepo({ '.env.example': 'API_URL=\r\nKEY=' });
    fakeTools();
    const r = await init(repo);
    const env = text(repo, '.env.example');
    expect(env.startsWith('API_URL=\r\nKEY=\r\n\r\n# optional: Semgrep token for scanboard')).toBe(true);
    expect(env).toMatch(/\r\n# SEMGREP_APP_TOKEN=\r\n$/);
    expect(env).not.toMatch(/[^\r]\n/);
    expect(r.out).toMatch(/✔ \.env\.example: optional SEMGREP_APP_TOKEN documented/);

    await init(repo);
    expect(text(repo, '.env.example')).toBe(env);
  });

  it('an empty .env.example: the token documented; none: none created', async () => {
    const repo = tempRepo({ '.env.example': '' });
    fakeTools();
    await init(repo);
    expect(text(repo, '.env.example')).toMatch(
      /^\n# optional: Semgrep token[^\n]*\n# use\. Read from \.env\.local or \.env; never needed in an image\.\n# SEMGREP_APP_TOKEN=\n$/,
    );
  });

  it('a launch.json of its own: left alone, the entries printed to paste', async () => {
    const own = '{\n  // mine\n  "version": "0.2.0",\n  "configurations": []\n}\n';
    const repo = tempRepo({ '.vscode/launch.json': own });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, '.vscode/launch.json')).toBe(own);
    expect(r.out).toMatch(
      /• \.vscode\/launch\.json exists \(and may hold comments\): add these to "configurations" yourself:\n\n {4}\{\n {6}\/\/ every check in parallel/,
    );
    expect(r.out).toContain(`"command": "${NPX} codeql"`);
  });

  it('a launch.json that already runs scanboard: nothing printed about it', async () => {
    for (const command of ['pnpm security audit', 'npx -y @websolutespa/scanboard@0.1.0 audit']) {
      const own = `{ "configurations": [{ "command": "${command}" }] }`;
      const repo = tempRepo({ '.vscode/launch.json': own });
      fakeTools();
      const r = await init(repo);
      expect(text(repo, '.vscode/launch.json')).toBe(own);
      expect(r.out).not.toMatch(/launch\.json/);
    }
  });
});

describe('scanboard init: package.json and the package manager', () => {
  it('a package.json, scanboard not installed: how to install it, no script added', async () => {
    const pkg = '{ "name": "app" }';
    const repo = tempRepo({ 'package.json': pkg, 'package-lock.json': '{}' });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, 'package.json')).toBe(pkg);
    expect(r.out).toMatch(
      /• To run scanboard as npx scanboard: npm i -D @websolutespa\/scanboard, then scanboard init again \(adds the script\)/,
    );
    // still run through npx: not installed
    expect(r.out).toContain(`Next: ${NPX} doctor`);
  });

  it('installed with pnpm: the "security" script, the node_modules schema, pnpm commands', async () => {
    const repo = installed({ 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n" });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, 'package.json')).toBe('{\n  "name": "app",\n  "scripts": {\n    "security": "scanboard"\n  }\n}\n');
    expect(json(repo, 'scanboard.json').$schema).toBe('./node_modules/@websolutespa/scanboard/scanboard.schema.json');
    // the node project found, not the copy of scanboard in node_modules
    expect(json(repo, 'scanboard.json').projects).toEqual([{ type: 'node', path: '.' }]);
    expect(text(repo, '.vscode/launch.json')).toMatch(/"command": "pnpm security --build"/);
    expect(r.out).toMatch(/✔ package\.json: "security": "scanboard" \(pnpm security, pnpm security codeql, …\)/);
    expect(r.out).toContain('Next: pnpm exec scanboard doctor (checks the tools on this machine), then pnpm security.');
  });

  it('the script added in the file own style: tabs and CRLF kept, other scripts too', async () => {
    const repo = installed({
      'package.json': '{\r\n\t"name": "app",\r\n\t"scripts": {\r\n\t\t"build": "tsc"\r\n\t}\r\n}',
      'yarn.lock': '',
    });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, 'package.json')).toMatch(
      /^\{\r\n\t"name": "app",\r\n\t"scripts": \{\r\n\t\t"build": "tsc",\r\n\t\t"security": "scanboard"\r\n\t\}\r\n\}\r/,
    );
    expect(r.out).toMatch(/\(yarn security, yarn security codeql, …\)/);
    expect(r.out).toContain('Next: yarn security doctor (checks the tools on this machine), then yarn security.');
  });

  // once ended in \r\r\n: the CRLF ending was added before every \n was turned into CRLF
  it('a CRLF package.json ends in one CRLF', async () => {
    const repo = installed({ 'package.json': '{\r\n  "name": "app"\r\n}\r\n' });
    fakeTools();
    await init(repo);
    expect(text(repo, 'package.json')).toBe('{\r\n  "name": "app",\r\n  "scripts": {\r\n    "security": "scanboard"\r\n  }\r\n}\r\n');
  });

  it.each([
    ['package-lock.json', 'npx scanboard'],
    ['npm-shrinkwrap.json', 'npx scanboard'],
    ['bun.lock', 'bun run security'],
    ['bun.lockb', 'bun run security'],
  ])('installed, %s: commands as %s', async (lock, run) => {
    const repo = installed({ [lock]: '' });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, '.vscode/launch.json')).toContain(`"command": "${run} audit"`);
    expect(r.out).toContain(`Next: ${run} doctor (checks the tools on this machine), then ${run}.`);
  });

  it('a package.json on one line: the script added, two-space indented', async () => {
    const repo = installed({ 'package.json': '{"name":"app"}' });
    fakeTools();
    await init(repo);
    expect(text(repo, 'package.json')).toBe('{\n  "name": "app",\n  "scripts": {\n    "security": "scanboard"\n  }\n}\n');
  });

  it('a "security" script of its own: kept, a note to point it to scanboard', async () => {
    const pkg = '{ "scripts": { "security": "snyk test" } }';
    const repo = installed({ 'package.json': pkg });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, 'package.json')).toBe(pkg);
    expect(r.out).toMatch(/• package\.json already has a "security" script \(snyk test\): point it to scanboard if you want/);
  });

  it('a "security" script that runs scanboard already: kept, nothing said', async () => {
    const pkg = '{ "scripts": { "security": "scanboard --build" } }';
    const repo = installed({ 'package.json': pkg });
    fakeTools();
    const r = await init(repo);
    expect(text(repo, 'package.json')).toBe(pkg);
    expect(r.out).not.toMatch(/package\.json/);
  });
});

describe('scanboard init: the Claude Code skill', () => {
  it('--skill: the skill copied from the package, overwritten on the next run', async () => {
    const repo = tempRepo();
    fakeTools();
    const skill = readFileSync(join(import.meta.dirname, '..', 'plugins', 'scanboard', 'skills', 'scanboard-fix', 'SKILL.md'), 'utf8');
    const r = await init(repo, '--skill');
    const target = '.claude/skills/scanboard-fix/SKILL.md';
    expect(text(repo, target)).toBe(skill);
    expect(r.out).toMatch(/✔ \.claude\/skills\/scanboard-fix\/SKILL\.md: the skill, copied/);
    expect(r.out).not.toMatch(/The scanboard-fix skill \(Claude Code\)/);

    writeFileSync(join(repo, target), 'old copy');
    await init(repo, '--skill');
    expect(text(repo, target)).toBe(skill);
  });

  it('--plugin: the plugin declared in a new .claude/settings.json, the install step to do', async () => {
    const repo = tempRepo();
    fakeTools();
    const r = await init(repo, '--plugin');
    expect(json(repo, '.claude/settings.json')).toEqual({
      extraKnownMarketplaces: { scanboard: { source: { source: 'github', repo: 'websolutespa/scanboard' } } },
      enabledPlugins: { 'scanboard@scanboard': true },
    });
    expect(r.out).toMatch(/✔ \.claude\/settings\.json: the scanboard plugin declared/);
    expect(r.out).toMatch(
      /• Install the plugin once on each machine, if not yet: claude plugin install scanboard@scanboard --scope project/,
    );
    expect(existsSync(join(repo, '.claude', 'skills'))).toBe(false);
  });

  it('--plugin with settings of its own: merged, nothing of theirs lost; already declared: untouched', async () => {
    const repo = tempRepo({
      '.claude/settings.json': JSON.stringify({
        permissions: { allow: ['Bash(ls)'] },
        extraKnownMarketplaces: { other: { source: { source: 'github', repo: 'o/o' } } },
        enabledPlugins: { 'other@other': true, 'scanboard@scanboard': false },
      }),
    });
    fakeTools();
    await init(repo, '--plugin');
    const settings = json(repo, '.claude/settings.json');
    expect(settings).toEqual({
      permissions: { allow: ['Bash(ls)'] },
      extraKnownMarketplaces: {
        other: { source: { source: 'github', repo: 'o/o' } },
        scanboard: { source: { source: 'github', repo: 'websolutespa/scanboard' } },
      },
      enabledPlugins: { 'other@other': true, 'scanboard@scanboard': true },
    });

    const before = text(repo, '.claude/settings.json');
    const r = await init(repo, '--plugin');
    expect(text(repo, '.claude/settings.json')).toBe(before);
    expect(r.out).not.toMatch(/settings\.json: the scanboard plugin declared/);
    expect(r.out).toMatch(/• Install the plugin once on each machine/);
  });

  it('--plugin, a marketplace of its own named scanboard: kept as it is', async () => {
    const mine = { source: { source: 'directory', path: '../scanboard' } };
    const repo = tempRepo({ '.claude/settings.json': JSON.stringify({ extraKnownMarketplaces: { scanboard: mine } }) });
    fakeTools();
    await init(repo, '--plugin');
    expect(json(repo, '.claude/settings.json')).toEqual({
      extraKnownMarketplaces: { scanboard: mine },
      enabledPlugins: { 'scanboard@scanboard': true },
    });
  });

  it('--plugin, settings with comments: exit 2, the file untouched', async () => {
    const own = '{\n  // mine\n  "model": "x"\n}\n';
    const repo = tempRepo({ '.claude/settings.json': own });
    fakeTools();
    const r = await init(repo, '--plugin');
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/\.claude\/settings\.json is not plain JSON: add the plugin by hand/);
    expect(text(repo, '.claude/settings.json')).toBe(own);
  });
});
