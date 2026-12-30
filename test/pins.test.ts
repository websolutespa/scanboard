/**
 * scripts/pins.mts (`pnpm pins`): the choice of a release, what the registries' answers mean, and the rewrite of the
 * sources. Pure: no network (the registries' answers are given), the real source files read as they are.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  choose,
  compareVersions,
  decideFiles,
  decideImage,
  decideNode,
  nodeVersion,
  PINS,
  readGroup,
  readGroups,
  waitingNotes,
  writeGroup,
  writeGroups,
  type FilePin,
  type ImagePin,
  type NodePin,
  type Release,
} from '../scripts/pins.mjs';
import { SYFT_IMAGE, SYFT_VERSION } from '../src/sbom.mjs';
import {
  SONAR_SCANNER_DOTNET_VERSION,
  SONAR_SCANNER_IMAGE,
  SONAR_SCANNER_SHA256,
  SONAR_SCANNER_VERSION,
  SONARQUBE_IMAGE,
  SONARQUBE_VERSION,
} from '../src/sonarqube-server.mjs';
import { TRIVY_IMAGE, TRIVY_VERSION } from '../src/trivy.mjs';

const root = join(import.meta.dirname, '..');
const source = (f: string) => readFileSync(join(root, f), 'utf8');
const pin = (name: string) => PINS.find((p) => p.name === name)! as ImagePin;
const cli = PINS.find((p) => p.kind === 'file') as FilePin;
const NOW = Date.parse('2026-12-18T12:00:00Z');
const rel = (version: string, published: string): Release => ({ version, published: `${published}T10:00:00Z` });
const D = (c: string) => c.repeat(64);

describe('the pins in the sources', () => {
  it('each version and digest is found exactly once, and is what the code uses', () => {
    const read = Object.fromEntries(
      PINS.filter((p) => p.kind !== 'node').map((p) => [
        p.name,
        { version: readGroup(source(p.file), p.versionAt), digest: p.kind === 'image' ? readGroup(source(p.file), p.digestAt) : undefined },
      ]),
    );
    expect(read.Trivy.version).toBe(TRIVY_VERSION);
    expect(TRIVY_IMAGE).toBe(`aquasec/trivy:${TRIVY_VERSION}@sha256:${read.Trivy.digest}`);
    expect(read.syft.version).toBe(SYFT_VERSION);
    expect(SYFT_IMAGE).toBe(`anchore/syft:v${SYFT_VERSION}@sha256:${read.syft.digest}`);
    expect(read.SonarQube.version).toBe(SONARQUBE_VERSION);
    expect(SONARQUBE_IMAGE).toBe(`sonarqube:${SONARQUBE_VERSION}-community@sha256:${read.SonarQube.digest}`);
    const node = read["SonarScanner's Node.js"];
    expect(SONAR_SCANNER_IMAGE).toBe(`node:${node.version}-slim@sha256:${node.digest}`);
    expect(read['SonarScanner CLI'].version).toBe(SONAR_SCANNER_VERSION);
    expect(cli.files.map((f) => readGroup(source(cli.file), f.at))).toEqual([SONAR_SCANNER_SHA256.amd64, SONAR_SCANNER_SHA256.arm64]);
    expect(read['SonarScanner for .NET'].version).toBe(SONAR_SCANNER_DOTNET_VERSION);
    expect(read.Semgrep.version).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('a rewrite changes the version and the digest, nothing else; a pattern found twice is refused', () => {
    const p = pin('Trivy');
    const before = source(p.file);
    const after = writeGroup(writeGroup(before, p.versionAt, '0.99.0'), p.digestAt, D('a'));
    expect(readGroup(after, p.versionAt)).toBe('0.99.0');
    expect(readGroup(after, p.digestAt)).toBe(D('a'));
    const changed = after.split('\n').filter((l, i) => l !== before.split('\n')[i]);
    expect(changed).toEqual([`export const TRIVY_VERSION = '0.99.0';`, expect.stringContaining(`@sha256:${D('a')}\``)]);
    expect(() => readGroup(`${before}\n${before}`, p.versionAt)).toThrow(/matches 2 times/);
  });

  it("release tags: what each pin takes as a version, and the image's tag for it", () => {
    expect(pin('Trivy').version('v0.77.0')).toBe('0.77.0');
    expect(pin('Trivy').version('v0.77.0-rc1')).toBeUndefined();
    expect(pin('syft').tag('1.58.0')).toBe('v1.58.0');
    expect(pin('SonarQube').tag('26.12.0.136340')).toBe('26.12.0.136340-community');
    expect(pin("SonarScanner's Node.js").tag('26.16.0')).toBe('26.16.0-slim');
    expect(cli.version('8.5.0.16571')).toBe('8.5.0.16571');
    expect(cli.version('v1')).toBeUndefined();
    expect(cli.files.map((f) => f.url('8.5.0.16571').split('/').pop())).toEqual([
      'sonar-scanner-cli-8.5.0.16571-linux-x64.zip.sha256',
      'sonar-scanner-cli-8.5.0.16571-linux-aarch64.zip.sha256',
    ]);
  });
});

describe('the Node.js pin: the Dockerfile and .nvmrc', () => {
  const node = PINS.find((p) => p.kind === 'node') as NodePin;
  const files = (dockerfile: string, nvmrc: string) => (f: string) => (f === 'Dockerfile' ? dockerfile : nvmrc);

  it("both of the Dockerfile's stages build on the version .nvmrc names", () => {
    const nvmrc = source('.nvmrc');
    expect(nvmrc).toMatch(/^\d+\.\d+\.\d+\n$/);
    expect(readGroups(source('Dockerfile'), node.sites[0].at)).toEqual([nvmrc.trim(), nvmrc.trim()]);
    expect(nodeVersion(node, source)).toBe(nvmrc.trim());
  });

  it('files that disagree: said, each with its version', () => {
    const two = 'FROM node:26.15.1-alpine AS build\nFROM node:26.14.0-alpine\n';
    expect(() => nodeVersion(node, files(two, '26.15.1\n'))).toThrow(
      'the versions differ: Dockerfile 26.15.1, Dockerfile 26.14.0, .nvmrc 26.15.1',
    );
    expect(() => nodeVersion(node, files('FROM node:26-alpine\n', '26.15.1\n'))).toThrow(/matches nothing/);
  });

  it('a rewrite moves every FROM and .nvmrc, nothing else', () => {
    const before = source('Dockerfile');
    const after = writeGroups(before, node.sites[0].at, '26.16.0');
    const changed = after.split('\n').filter((l, i) => l !== before.split('\n')[i]);
    expect(changed).toEqual(['FROM node:26.16.0-alpine AS build', 'FROM node:26.16.0-alpine']);
    expect(writeGroups('26.15.1\n', node.sites[1].at, '26.16.0')).toBe('26.16.0\n');
    expect(node.tag('26.16.0')).toBe('26.16.0-alpine');
  });

  it('a ready release with its image: an update; without it yet: current, said', () => {
    const ready = { ready: rel('26.16.0', '2026-12-01'), waiting: [] };
    expect(decideNode(node, ready, { '26.16.0-alpine': `sha256:${D('1')}` })).toEqual({
      status: 'update',
      to: { version: '26.16.0' },
      notes: ['released 2026-12-01; Dockerfile and .nvmrc move together'],
    });
    expect(decideNode(node, ready, { '26.16.0-alpine': null })).toEqual({
      status: 'current',
      notes: ['26.16.0 is released but has no 26.16.0-alpine image on Docker Hub yet'],
    });
    expect(decideNode(node, { waiting: [] }, {})).toEqual({ status: 'current', notes: [] });
  });
});

describe('the choice of a release', () => {
  it('versions compare by number, underscores too', () => {
    expect(compareVersions('1.190.0', '1.99.0')).toBe(1);
    expect(compareVersions('12.10.0.1_8.10.0', '12.5.0.4351_8.5.0')).toBe(1);
    expect(compareVersions('0.76.2', '0.76.2')).toBe(0);
  });

  it('the highest release out long enough; the newer ones waiting, soonest first; never an older one', () => {
    const releases = [
      rel('1.190.0', '2026-12-17'),
      rel('1.189.0', '2026-12-09'),
      rel('1.188.0', '2026-12-02'),
      rel('1.187.0', '2026-11-20'),
      rel('1.186.0', '2026-11-10'),
    ];
    const c = choose('1.186.0', releases, NOW, 14);
    expect(c.ready?.version).toBe('1.188.0');
    expect(c.waiting.map((w) => [w.version, w.readyOn])).toEqual([
      ['1.189.0', '2026-12-23'],
      ['1.190.0', '2026-12-31'],
    ]);
    expect(waitingNotes(c)).toEqual(['not out long enough yet: 1.189.0 ready on 2026-12-23, 1.190.0 on 2026-12-31']);
    expect(choose('1.188.0', releases, NOW, 14).ready).toBeUndefined();
    expect(choose('1.190.0', releases, NOW, 14)).toEqual({ waiting: [] });
    expect(choose('1.188.0', releases, NOW, 0).ready?.version).toBe('1.190.0');
    // a patch on an older line, released later, isn't taken over the higher version
    expect(choose('1.186.0', [rel('1.188.0', '2026-11-01'), rel('1.187.5', '2026-11-02')], NOW, 14).ready?.version).toBe('1.188.0');
  });
});

describe("the registries' answers", () => {
  const trivy = pin('Trivy');
  const sonar = pin('SonarQube');
  const current = { version: '0.76.2', digest: D('1') };
  const ready = { ready: rel('0.77.0', '2026-12-01'), waiting: [] };

  it('a ready release on both registries, the same digest: an update', () => {
    const hub = { '0.76.2': `sha256:${D('1')}`, [`sha256:${D('1')}`]: `sha256:${D('1')}`, '0.77.0': `sha256:${D('2')}` };
    const d = decideImage(trivy, current, ready, hub, { '0.76.2': `sha256:${D('1')}`, '0.77.0': `sha256:${D('2')}` });
    expect(d).toMatchObject({ status: 'update', to: { version: '0.77.0', digest: D('2') } });
    expect(d.notes.join()).toMatch(/released 2026-12-01; Docker Hub and ghcr\.io agree/);
  });

  it('the mirror disagreeing, the pinned tag moved, the pinned digest gone: alarms, and nothing to write', () => {
    const hub = { '0.76.2': `sha256:${D('1')}`, [`sha256:${D('1')}`]: `sha256:${D('1')}`, '0.77.0': `sha256:${D('2')}` };
    const mirrorOff = decideImage(trivy, current, ready, hub, { '0.76.2': `sha256:${D('1')}`, '0.77.0': `sha256:${D('3')}` });
    expect(mirrorOff).toMatchObject({ status: 'alarm' });
    expect(mirrorOff.to).toBeUndefined();
    const moved = decideImage(trivy, current, ready, { ...hub, '0.76.2': `sha256:${D('9')}` }, {});
    expect(moved.status).toBe('alarm');
    expect(moved.to).toBeUndefined();
    expect(moved.notes.join()).toMatch(/the tag 0\.76\.2 now points to sha256:999.*a release re-pushed, or the registry compromised/);
    const gone = decideImage(trivy, current, ready, { ...hub, [`sha256:${D('1')}`]: null }, {});
    expect(gone).toMatchObject({ status: 'alarm', notes: [expect.stringMatching(/pinned digest is gone/)] });
  });

  it('an official image rebuilt under its tag: offered as a rebuild, once the mirror agrees; a newer release wins', () => {
    const now = { version: '26.12.0.136340', digest: D('1') };
    const tag = '26.12.0.136340-community';
    const hub = { [tag]: `sha256:${D('2')}`, [`sha256:${D('1')}`]: `sha256:${D('1')}` };
    expect(decideImage(sonar, now, { waiting: [] }, hub, { [tag]: `sha256:${D('2')}` })).toMatchObject({
      status: 'rebuilt',
      to: { version: '26.12.0.136340', digest: D('2') },
    });
    expect(decideImage(sonar, now, { waiting: [] }, hub, { [tag]: `sha256:${D('3')}` }).status).toBe('alarm');
    const newer = { ready: rel('26.13.0.1', '2026-12-01'), waiting: [] };
    const both = { ...hub, '26.13.0.1-community': `sha256:${D('4')}` };
    expect(decideImage(sonar, now, newer, both, { [tag]: `sha256:${D('2')}`, '26.13.0.1-community': `sha256:${D('4')}` })).toMatchObject({
      status: 'update',
      to: { version: '26.13.0.1', digest: D('4') },
    });
  });

  it('files pinned by SHA-256: an update once all are published; the pinned version published with others: an alarm', () => {
    const pinned = [D('1'), D('2')];
    const newer = { ready: rel('8.6.0.17000', '2026-12-01'), waiting: [] };
    expect(decideFiles(cli, pinned, { waiting: [] }, pinned, [])).toEqual({ status: 'current', notes: [] });
    expect(decideFiles(cli, pinned, newer, pinned, [D('3'), D('4')])).toEqual({
      status: 'update',
      to: { version: '8.6.0.17000', sha256s: [D('3'), D('4')] },
      notes: ['released 2026-12-01; the SHA-256s its publisher gives'],
    });
    expect(decideFiles(cli, pinned, newer, pinned, [D('3'), null])).toEqual({
      status: 'current',
      notes: ['8.6.0.17000 is released but not all its files are published yet'],
    });
    for (const now of [
      [D('1'), D('9')],
      [null, D('2')],
    ]) {
      const d = decideFiles(cli, pinned, newer, now, [D('3'), D('4')]);
      expect(d.status).toBe('alarm');
      expect(d.to).toBeUndefined();
    }
  });

  it('nothing newer: current; a release without its image yet: current, said', () => {
    const hub = { '0.76.2': `sha256:${D('1')}`, [`sha256:${D('1')}`]: `sha256:${D('1')}`, '0.77.0': null };
    expect(decideImage(trivy, current, { waiting: [] }, hub, {})).toEqual({ status: 'current', notes: [] });
    expect(decideImage(trivy, current, ready, hub, { '0.77.0': null })).toMatchObject({
      status: 'current',
      notes: ['0.77.0 is released but has no image on Docker Hub yet'],
    });
  });
});
