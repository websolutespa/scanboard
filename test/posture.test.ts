/**
 * The install posture of a node project (src/posture.mts, fromPosture in src/findings.mts), on lockfiles made by each
 * package manager for one project (test/samples/posture/: npm 11.20, pnpm 12.15, yarn 1.22 and 4.19, bun 1.4.5, with
 * scripts off): `ms` from the registry, `is-number` from git, `escape-string-regexp` from a tarball URL, and `esbuild`
 * (install script, a package per platform) as a dev dependency. The settings are given per test.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromPosture } from '../src/findings.mjs';
import {
  atLeast,
  bunInstall,
  configuredRegistries,
  declaredVersion,
  iniValues,
  lockEntries,
  nodePosture,
  yamlTop,
  type Pm,
  type PostureInput,
} from '../src/posture.mjs';

const sample = (f: string) => readFileSync(join(import.meta.dirname, 'samples', 'posture', `${f}.sample`), 'utf8');
const LOCKS: Record<string, [Pm, string, string]> = {
  npm: ['npm', 'package-lock.json', sample('package-lock.json')],
  pnpm: ['pnpm', 'pnpm-lock.yaml', sample('pnpm-lock.yaml')],
  yarn1: ['yarn', 'yarn.lock', sample('yarn1.lock')],
  yarn4: ['yarn', 'yarn.lock', sample('yarn4.lock')],
  bun: ['bun', 'bun.lock', sample('bun.lock')],
};
const PACKAGE = sample('package.json');

/** a project of that lockfile, with these files besides (package.json: the sample's, unless given) */
function project(which: keyof typeof LOCKS, files: Record<string, string> = {}, ranVersion?: string, lockText?: string): PostureInput {
  const [pm, lockFile, text] = LOCKS[which];
  const all: Record<string, string> = { 'package.json': PACKAGE, [lockFile]: lockText ?? text, ...files };
  return { pm, lockFile, read: (f) => all[f], ranVersion };
}
const rules = (input: PostureInput) => nodePosture(input).problems.map((p) => `${p.severity} ${p.rule}`);
const settingRules = (input: PostureInput) =>
  nodePosture(input)
    .problems.filter((p) => p.rule === 'install-scripts' || p.rule === 'release-age')
    .map((p) => p.rule);

describe('the files read', () => {
  it('versions: x.y.z compared as numbers; the declared one, exact only, of the same package manager', () => {
    expect(atLeast('11.10.0', '11.9.0')).toBe(true);
    expect(atLeast('4.9.4', '4.10.0')).toBe(false);
    expect(atLeast('12.0.0', '12.0.0')).toBe(true);
    expect(declaredVersion({ packageManager: 'pnpm@10.12.1+sha512.abc' }, 'pnpm')).toBe('10.12.1');
    expect(declaredVersion({ packageManager: 'pnpm@10.12.1' }, 'npm')).toBeUndefined();
    expect(declaredVersion({ devEngines: { packageManager: { name: 'npm', version: '11.16.0' } } }, 'npm')).toBe('11.16.0');
    expect(declaredVersion({ devEngines: { packageManager: [{ name: 'yarn', version: '4.15.0' }] } }, 'yarn')).toBe('4.15.0');
    expect(declaredVersion({ devEngines: { packageManager: { name: 'npm', version: '>=11' } } }, 'npm')).toBeUndefined();
  });

  it('.npmrc and .yarnrc, pnpm-workspace.yaml and .yarnrc.yml, bunfig.toml', () => {
    const rc = iniValues('# comment\nIgnore-Scripts = true\n; another\nmin-release-age=3\n@acme:registry="https://npm.acme.test/"\n');
    expect([...rc]).toEqual([
      ['ignore-scripts', 'true'],
      ['min-release-age', '3'],
      ['@acme:registry', 'https://npm.acme.test/'],
    ]);
    expect(iniValues('ignore-scripts true\n--registry "https://r.test/"\n').get('registry')).toBe('https://r.test/');
    const ws = yamlTop("\uFEFFpackages:\n  - 'apps/*'\nminimumReleaseAge: 4320 # 3 days\nallowBuilds:\n  esbuild: true\n  '*': false\n");
    expect(ws.get('minimumReleaseAge')).toBe('4320');
    expect(ws.get('allowBuilds')).toBe("esbuild: true\n'*': false");
    expect(ws.get('packages')).toBe("- 'apps/*'");
    expect(yamlTop('enableScripts: false\nnpmMinimalAgeGate: "3d"\n').get('npmMinimalAgeGate')).toBe('3d');
    const bun = bunInstall(
      '[install]\nminimumReleaseAge = 259200 # 3 days\n[install.scopes]\nacme = "https://npm.acme.test/"\n[run]\nx = 1\n',
    );
    expect([...bun]).toEqual([['minimumReleaseAge', '259200']]);
  });
});

describe('the lockfiles', () => {
  it('each package with where it comes from, as each package manager writes it', () => {
    const summary = (which: keyof typeof LOCKS) => {
      const [pm, lockFile, text] = LOCKS[which];
      const entries = lockEntries(pm, lockFile, text)!;
      return entries
        .filter((e) => !e.name.startsWith('@esbuild/'))
        .map((e) => `${e.name} ${e.source}${e.host ? ` ${e.host}` : ''}${e.integrity ? '' : ' no-integrity'}`);
    };
    expect(summary('npm')).toEqual([
      'esbuild registry registry.npmjs.org',
      'escape-string-regexp tarball',
      'is-number git no-integrity',
      'ms registry registry.npmjs.org',
    ]);
    expect(summary('pnpm')).toEqual(['esbuild registry', 'escape-string-regexp tarball', 'is-number git', 'ms registry']);
    // yarn 1: no integrity for a URL's or git's tarball, the registry's host in `resolved`
    expect(summary('yarn1')).toEqual([
      'esbuild registry registry.yarnpkg.com',
      'escape-string-regexp tarball no-integrity',
      'is-number git no-integrity',
      'ms registry registry.yarnpkg.com',
    ]);
    // yarn 4: a checksum for every package it downloaded; the workspace itself isn't a package
    expect(summary('yarn4')).toEqual(['esbuild registry', 'escape-string-regexp tarball', 'is-number git', 'ms registry']);
    expect(summary('bun')).toEqual(['esbuild registry', 'escape-string-regexp tarball', 'is-number git', 'ms registry']);
    for (const which of Object.keys(LOCKS)) expect(lockEntries(...LOCKS[which])).toHaveLength(29);
    // yarn 4 records no checksum for the packages of other platforms, which it never downloads: not missing
    const [, , yarn4] = LOCKS.yarn4;
    expect(yarn4).toMatch(/"@esbuild\/aix-ppc64@npm:0\.25\.0":\r?\n {2}version: 0\.25\.0\r?\n {2}resolution: "[^"]+"\r?\n {2}conditions:/);
    expect(lockEntries('yarn', 'yarn.lock', yarn4)!.every((e) => e.integrity)).toBe(true);
    expect(lockEntries('bun', 'bun.lockb', 'binary')).toBeUndefined();
    expect(lockEntries('npm', 'package-lock.json', '{')).toBeUndefined();
  });

  it('git and a tarball URL in every lockfile: one finding each, at the first entry, production first', () => {
    for (const which of Object.keys(LOCKS)) {
      const problems = nodePosture(project(which)).problems.filter((p) => p.rule === 'git' || p.rule === 'tarball');
      expect(problems.map((p) => [p.rule, p.severity, p.title])).toEqual([
        ['git', 'medium', '1 dependency installed from git'],
        ['tarball', 'medium', '1 dependency installed from a tarball URL'],
      ]);
      const [lockFile, text] = [LOCKS[which][1], LOCKS[which][2]];
      for (const p of problems) {
        expect(p.file).toBe(lockFile);
        const at = text.split('\n')[p.line! - 1];
        expect(at).toContain(p.rule === 'git' ? 'is-number' : 'escape-string-regexp');
      }
    }
  });

  it('only dev dependencies: one step lower, said so', () => {
    // pnpm's importer lists is-number among the dev dependencies
    const [, , text] = LOCKS.pnpm;
    const dev = text.replace(
      /( {4}dependencies:\n)((?: {6}escape-string-regexp:\n.*\n.*\n))( {6}is-number:\n.*\n.*\n)((?: {6}ms:\n.*\n.*\n))( {4}devDependencies:\n)/,
      '$1$2$4$5$3',
    );
    expect(dev).not.toBe(text);
    const git = nodePosture(project('pnpm', {}, undefined, dev)).problems.find((p) => p.rule === 'git')!;
    expect(git).toMatchObject({ severity: 'low', details: 'is-number@7.0.0 (dev) · only dev dependencies' });
  });

  it('a registry package without its integrity hash; a host the project does not configure as a registry', () => {
    const [, , npm] = LOCKS.npm;
    const lock = JSON.parse(npm) as { packages: Record<string, { resolved?: string; integrity?: string }> };
    delete lock.packages['node_modules/ms'].integrity;
    lock.packages['node_modules/esbuild'].resolved = 'https://npm.acme.test/esbuild/-/esbuild-0.25.0.tgz';
    const text = JSON.stringify(lock, null, 2);
    expect(rules(project('npm', {}, undefined, text)).filter((r) => /integrity|registry-host/.test(r))).toEqual([
      'medium integrity',
      'note registry-host',
    ]);
    const host = nodePosture(project('npm', {}, undefined, text)).problems.find((p) => p.rule === 'registry-host')!;
    expect(host).toMatchObject({ key: 'npm.acme.test', title: "1 package from npm.acme.test, a registry the project doesn't configure" });
    // configured in .npmrc, for every package or a scope: the project's own
    for (const npmrc of ['registry=https://npm.acme.test/\n', '@acme:registry=https://npm.acme.test/\n'])
      expect(rules(project('npm', { '.npmrc': npmrc }, undefined, text))).not.toContain('note registry-host');
    expect([
      ...configuredRegistries((f) => ({ '.yarnrc.yml': 'npmScopes:\n  acme:\n    npmRegistryServer: "https://y.test"\n' })[f]),
    ]).toContain('y.test');
    // yarn 1 lockfiles from before 1.10 have no integrity lines
    const [, , yarn1] = LOCKS.yarn1;
    const old = yarn1.replace(/\r?\n {2}integrity .*/g, '');
    expect(nodePosture(project('yarn1', {}, undefined, old)).problems.find((p) => p.rule === 'integrity')).toMatchObject({
      severity: 'medium',
      title: '27 registry packages without an integrity hash in yarn.lock',
      details: expect.stringMatching(/^ms@2\.1\.3, @esbuild\/aix-ppc64@0\.25\.0 \(dev\), /),
    });
  });
});

describe('the settings, for the version of the package manager', () => {
  it('npm: install scripts until 12 (strict-allow-scripts from 11.16), min-release-age from 11.10', () => {
    expect(settingRules(project('npm', {}, '11.9.0'))).toEqual(['install-scripts']);
    expect(settingRules(project('npm', {}, '11.10.0'))).toEqual(['install-scripts', 'release-age']);
    expect(settingRules(project('npm', { '.npmrc': 'ignore-scripts=true\nmin-release-age=3\n' }, '11.10.0'))).toEqual([]);
    expect(settingRules(project('npm', { '.npmrc': 'strict-allow-scripts=true\nmin-release-age=3\n' }, '11.15.0'))).toEqual([
      'install-scripts',
    ]);
    expect(settingRules(project('npm', { '.npmrc': 'strict-allow-scripts=true\nmin-release-age=3\n' }, '11.16.0'))).toEqual([]);
    expect(settingRules(project('npm', { '.npmrc': 'min-release-age=0\n' }, '12.0.0'))).toEqual(['release-age']);
    expect(settingRules(project('npm', { '.npmrc': 'dangerously-allow-all-scripts=true\nmin-release-age=3\n' }, '12.2.3'))).toEqual([
      'install-scripts',
    ]);
    const scripts = nodePosture(project('npm', {}, '11.20.0')).problems[0];
    expect(scripts).toMatchObject({
      rule: 'install-scripts',
      severity: 'medium',
      title: "npm runs every dependency's install scripts",
      file: 'package.json', // no .npmrc to point to
      fix: 'Move to npm 12, which runs only the install scripts allowScripts in package.json approves (`npm install-scripts approve` records them), or set `strict-allow-scripts=true` in .npmrc with the approvals in allowScripts.',
    });
    // the packages the lockfile says have install scripts
    expect(scripts.details).toMatch(/ · 1 package\(s\) in package-lock\.json have install scripts: esbuild@0\.25\.0 \(dev\)$/);
  });

  it('pnpm: build scripts before 10 (or every one allowed); minimumReleaseAge from 10.16, a day by default from 11', () => {
    expect(settingRules(project('pnpm', {}, '9.15.0'))).toEqual(['install-scripts']);
    const only = JSON.stringify({ ...JSON.parse(PACKAGE), pnpm: { onlyBuiltDependencies: ['esbuild'] } });
    expect(settingRules(project('pnpm', { 'package.json': only }, '9.15.0'))).toEqual([]);
    expect(settingRules(project('pnpm', {}, '10.15.0'))).toEqual([]);
    expect(settingRules(project('pnpm', {}, '10.16.0'))).toEqual(['release-age']);
    expect(settingRules(project('pnpm', { 'pnpm-workspace.yaml': 'minimumReleaseAge: 1440\n' }, '10.16.0'))).toEqual([]);
    expect(settingRules(project('pnpm', { '.npmrc': 'minimum-release-age=1440\n' }, '10.16.0'))).toEqual([]);
    expect(
      settingRules(project('pnpm', { 'pnpm-workspace.yaml': 'minimumReleaseAge: 1440\ndangerouslyAllowAllBuilds: true\n' }, '10.20.0')),
    ).toEqual(['install-scripts']);
    expect(
      settingRules(project('pnpm', { 'pnpm-workspace.yaml': 'minimumReleaseAge: 1440\nneverBuiltDependencies: []\n' }, '10.20.0')),
    ).toEqual(['install-scripts']);
    expect(settingRules(project('pnpm', {}, '11.0.0'))).toEqual([]);
    expect(settingRules(project('pnpm', { 'pnpm-workspace.yaml': 'minimumReleaseAge: 0\n' }, '12.15.0'))).toEqual(['release-age']);
    expect(settingRules(project('pnpm', { 'pnpm-workspace.yaml': "allowBuilds:\n  '*': true\n" }, '12.15.0'))).toEqual(['install-scripts']);
    // pnpm 11 reads its settings from pnpm-workspace.yaml alone
    const field = JSON.stringify({ ...JSON.parse(PACKAGE), pnpm: { dangerouslyAllowAllBuilds: true } });
    expect(settingRules(project('pnpm', { 'package.json': field }, '11.0.0'))).toEqual([]);
    expect(settingRules(project('pnpm', { 'package.json': field }, '10.20.0'))).toEqual(['install-scripts', 'release-age']);
    const all = nodePosture(project('pnpm', { 'pnpm-workspace.yaml': 'dangerouslyAllowAllBuilds: true\n' }, '12.15.0')).problems[0];
    expect(all).toMatchObject({
      file: 'pnpm-workspace.yaml',
      details: expect.stringMatching(/^pnpm 12\.15\.0 with dangerouslyAllowAllBuilds in pnpm-workspace\.yaml · /),
    });
  });

  it('yarn: 1 runs them all; 2+ until 4.14 unless enableScripts: false; npmMinimalAgeGate from 4.10, a day by default from 4.15', () => {
    expect(settingRules(project('yarn1', {}, '1.22.22'))).toEqual(['install-scripts']);
    expect(settingRules(project('yarn1', { '.yarnrc': 'ignore-scripts true\n' }, '1.22.22'))).toEqual([]);
    expect(settingRules(project('yarn4', {}, '3.8.7'))).toEqual(['install-scripts']);
    expect(settingRules(project('yarn4', { '.yarnrc.yml': 'enableScripts: false\n' }, '3.8.7'))).toEqual([]);
    expect(settingRules(project('yarn4', {}, '4.10.0'))).toEqual(['install-scripts', 'release-age']);
    expect(settingRules(project('yarn4', { '.yarnrc.yml': 'enableScripts: false\nnpmMinimalAgeGate: 3d\n' }, '4.10.0'))).toEqual([]);
    expect(settingRules(project('yarn4', {}, '4.14.0'))).toEqual(['release-age']);
    expect(settingRules(project('yarn4', {}, '4.15.0'))).toEqual([]);
    expect(settingRules(project('yarn4', { '.yarnrc.yml': 'npmMinimalAgeGate: 0\nenableScripts: true\n' }, '4.19.0'))).toEqual([
      'install-scripts',
      'release-age',
    ]);
  });

  it('bun: an allowlist always; minimumReleaseAge from 1.3', () => {
    expect(settingRules(project('bun', {}, '1.2.23'))).toEqual([]);
    expect(settingRules(project('bun', {}, '1.3.0'))).toEqual(['release-age']);
    expect(settingRules(project('bun', { 'bunfig.toml': '[install]\nminimumReleaseAge = 259200\n' }, '1.4.5'))).toEqual([]);
    expect(settingRules(project('bun', { 'bunfig.toml': '[install]\nminimumReleaseAge = "3d"\n' }, '1.4.5'))).toEqual([]);
    expect(nodePosture(project('bun', { 'bunfig.toml': '[install]\nminimumReleaseAge = 0\n' }, '1.4.5')).problems[0]).toMatchObject({
      rule: 'release-age',
      severity: 'low',
      file: 'bunfig.toml',
    });
  });

  it("the declared version over the one that ran; neither: the settings aren't judged, the lockfile still is", () => {
    const declared = JSON.stringify({ ...JSON.parse(PACKAGE), packageManager: 'npm@12.2.3' });
    const posture = nodePosture(project('npm', { 'package.json': declared, '.npmrc': 'min-release-age=3\n' }, '11.9.0'));
    expect(posture).toMatchObject({ version: '12.2.3', versionFrom: 'declared' });
    expect(posture.problems.map((p) => p.rule)).toEqual(['git', 'tarball']);
    const unknown = nodePosture(project('yarn1'));
    expect(unknown).toMatchObject({ version: undefined, versionFrom: undefined });
    expect(unknown.problems.map((p) => p.rule)).toEqual(['git', 'tarball']);
  });
});

describe('the findings', () => {
  // finding IDs are a public API (suppressions refer to them): the rule and the project's folder (and the host)
  it('audit findings in the config area, by rule and project; IDs stay as 0.11.0 computes them', () => {
    const [, , npm] = LOCKS.npm;
    const lock = JSON.parse(npm) as { packages: Record<string, { resolved?: string }> };
    lock.packages['node_modules/ms'].resolved = 'https://npm.acme.test/ms/-/ms-2.1.3.tgz';
    const problems = nodePosture(project('npm', {}, '11.20.0', JSON.stringify(lock, null, 2))).problems;
    const root = fromPosture(problems, '.');
    const web = fromPosture(problems, 'apps/web');
    expect(root.map((f) => `${f.id} ${f.rule} ${f.severity} ${f.location}`)).toMatchInlineSnapshot(`
      [
        "audit-c4d5375b posture/install-scripts medium package.json",
        "audit-68fb28d3 posture/release-age low package.json",
        "audit-8bf70636 posture/git medium package-lock.json:497",
        "audit-a4a531ab posture/tarball medium package-lock.json:485",
        "audit-b3840e14 posture/registry-host low package-lock.json:505",
      ]
    `);
    expect(web[2]).toMatchObject({
      check: 'audit',
      area: 'config',
      location: 'apps/web/package-lock.json:497',
      file: 'apps/web/package-lock.json',
      line: 497,
    });
    expect(new Set([...root, ...web].map((f) => f.id)).size).toBe(root.length * 2);
    expect(root.map((f) => f.cwe)).toEqual([['CWE-829'], ['CWE-1357'], ['CWE-829'], ['CWE-829'], ['CWE-829']]);
    expect(root[0]).not.toHaveProperty('package');
  });
});
