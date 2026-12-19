/**
 * The image's base image (src/base-image.mts): the final stage's FROM, today's base's packages, the version order, and
 * the image findings sorted against them, with the note a rebuild earns.
 */
import { describe, expect, it } from 'vitest';
import {
  baseFiles,
  basePackages,
  compareOsVersions,
  baseVulnerabilities,
  compareWithBase,
  copyKey,
  finalBase,
  groupOf,
  noteIdOf,
  releaseOf,
  type BaseComparison,
} from '../src/base-image.mjs';
import type { SecurityFinding } from '../src/findings.mjs';
import type { TrivyReport } from '../src/trivy.mjs';

describe('finalBase', () => {
  it("the final stage's FROM, through the stages it names, its ARG defaults filled in", () => {
    const dockerfile = [
      'ARG NODE=26',
      'FROM node:${NODE}-alpine AS base',
      'FROM base AS build',
      'RUN pnpm build',
      'FROM base',
      'COPY --from=build /app /app',
    ].join('\n');
    expect(finalBase(dockerfile)).toEqual({ image: 'node:26-alpine', pull: 'node:26-alpine', line: 2, pinned: false });
    expect(finalBase('FROM node:26 AS build\nFROM nginx:1.29-alpine\n')).toMatchObject({ pull: 'nginx:1.29-alpine', line: 2 });
    expect(finalBase('FROM mcr.microsoft.com/dotnet/aspnet:9.0\n')).toMatchObject({ pull: 'mcr.microsoft.com/dotnet/aspnet:9.0' });
  });

  it('pinned by digest: the tag is what to pull; none to compare with, said why', () => {
    const digest = `sha256:${'a'.repeat(64)}`;
    expect(finalBase(`FROM node:26-alpine@${digest}\n`)).toEqual({
      image: `node:26-alpine@${digest}`,
      pull: 'node:26-alpine',
      line: 1,
      pinned: true,
    });
    expect(finalBase(`FROM node@${digest}\n`)).toBe('its FROM (line 1) is pinned by digest alone: no tag to compare with');
    expect(finalBase('FROM golang:1.25 AS build\nFROM scratch\n')).toBe('built FROM scratch: no base image');
    expect(finalBase('ARG BASE\nFROM ${BASE}\n')).toBe('its FROM (line 2) names a build argument with no default');
    expect(finalBase('# nothing\n')).toBe('no FROM');
  });
});

describe('compareOsVersions', () => {
  it("Alpine's and Debian's versions, in dpkg's order", () => {
    const older = (a: string, b: string) => {
      expect(compareOsVersions(a, b)).toBeLessThan(0);
      expect(compareOsVersions(b, a)).toBeGreaterThan(0);
    };
    older('1.37.0-r35', '1.38.0-r2');
    older('1.38.0-r2', '1.38.0-r10'); // the revision as a number
    older('3.5.4-r0', '3.5.4-r1');
    older('1.2.13', '1.2.13.1');
    older('2.38.1-5+deb12u2', '2.38.1-5+deb12u3');
    older('1.0~rc1-1', '1.0-1'); // ~ before the release
    older('7.88.1-10+deb12u12', '8.14.1-2');
    expect(compareOsVersions('1:2.38.1-5', '2.38.1-5')).toBe(0); // epochs left out
    expect(compareOsVersions('1.38.0-r10', '1.38.0-r10')).toBe(0);
  });
});

const finding = (
  id: string,
  name: string,
  version: string,
  fixedIn?: string,
  ecosystem = 'apk',
  image = 'shop:latest',
): SecurityFinding => ({
  id,
  check: 'image',
  severity: 'medium',
  area: 'image',
  rule: `CVE-${id}`,
  title: `CVE-${id} in ${name} ${version}`,
  location: `${image}: ${ecosystem}/${name}@${version}`,
  package: { name, version, ecosystem, ...(fixedIn ? { fixedIn } : {}) },
  fix: 'the scanner’s advice',
});

describe('basePackages and groupOf', () => {
  const report: TrivyReport = {
    SchemaVersion: 2,
    Results: [
      {
        Target: 'node:26-alpine (alpine 3.25.1)',
        Class: 'os-pkgs',
        Type: 'alpine',
        Packages: [
          { Name: 'busybox-binsh', Version: '1.38.0-r13', SrcName: 'busybox', SrcVersion: '1.38.0-r13' },
          { Name: 'busybox', Version: '1.38.0-r13', SrcName: 'busybox', SrcVersion: '1.38.0-r13' },
          { Name: 'libssl3', Version: '3.5.4-r0', SrcName: 'openssl', SrcVersion: '3.5.4-r0' },
        ],
      },
      {
        Target: 'usr/local/lib/node_modules/npm/package.json',
        Class: 'lang-pkgs',
        Type: 'node-pkg',
        Packages: [
          { Name: 'glob', Version: '10.5.0', FilePath: 'usr/local/lib/node_modules/npm/node_modules/glob/package.json' },
          { Name: 'tar', Version: '7.4.3', FilePath: 'usr/local/lib/node_modules/npm/node_modules/tar/package.json' },
          { Name: 'semver', Version: '7.7.2' }, // no file: left out
        ],
      },
    ],
  };
  const base = basePackages(report);
  const files = baseFiles(report);
  const npm = (name: string) => `usr/local/lib/node_modules/npm/node_modules/${name}/package.json`;
  const lang = (name: string, version: string, fixedIn: string, ...paths: string[]) => {
    const f = finding(name, name, version, fixedIn, 'npm');
    return { ...f, package: { ...f.package!, paths } };
  };

  it("each source and binary package's version; language packages left out", () => {
    expect(Object.fromEntries(base)).toEqual({
      busybox: '1.38.0-r13',
      'busybox-binsh': '1.38.0-r13',
      libssl3: '3.5.4-r0',
      openssl: '3.5.4-r0',
    });
  });

  it("rebuild when today's base has the fix, base when it doesn't, ours when it hasn't the package", () => {
    expect(groupOf(finding('1', 'busybox', '1.37.0-r35', '1.38.0-r10'), { packages: base, sameRelease: true })).toEqual({
      group: 'rebuild',
      today: '1.38.0-r13',
    });
    expect(groupOf(finding('2', 'openssl', '3.5.3-r0', '3.5.5-r0'), { packages: base, sameRelease: true })).toEqual({
      group: 'base',
      today: '3.5.4-r0',
    });
    expect(groupOf(finding('3', 'openssl', '3.5.3-r0'), { packages: base, sameRelease: true })?.group).toBe('base'); // no fix yet
    expect(groupOf(finding('4', 'curl', '8.14.1-r0', '8.14.1-r2'), { packages: base, sameRelease: true })).toEqual({ group: 'ours' });
    // a language package without its files: can't be told
    expect(groupOf(finding('5', 'glob', '10.4.5', '10.5.0', 'npm'), { packages: base, files })).toBeUndefined();
  });

  it("language packages by file: every copy at the same path in the base is the base's; none, the app's; some, not told", () => {
    expect(Object.fromEntries(files)).toEqual({
      [npm('glob')]: { name: 'glob', version: '10.5.0' },
      [npm('tar')]: { name: 'tar', version: '7.4.3' },
    });
    expect(groupOf(lang('glob', '10.4.2', '10.5.0', npm('glob')), { packages: base, files })).toEqual({
      group: 'rebuild',
      today: '10.5.0',
    });
    expect(groupOf(lang('tar', '7.4.3', '7.5.1', npm('tar')), { packages: base, files })).toEqual({ group: 'base', today: '7.4.3' });
    expect(groupOf(lang('qs', '6.7.0', '6.7.3', 'app/node_modules/qs/package.json'), { packages: base, files })).toEqual({ group: 'ours' });
    // the npm's copy and the app's: a rebuild leaves the app's
    expect(
      groupOf(lang('glob', '10.4.2', '10.5.0', 'app/node_modules/glob/package.json', npm('glob')), { packages: base, files }),
    ).toBeUndefined();
    // npm's own nested copy, gone from today's npm: inside the tree the base ships, so a rebuild removes it
    const nested = 'usr/local/lib/node_modules/npm/node_modules/cacache/node_modules/tar/package.json';
    expect(groupOf(lang('tar', '7.4.3', '7.5.1', nested), { packages: base, files })).toEqual({ group: 'rebuild' });
    expect(groupOf(lang('tar', '6.2.1', '7.5.1', nested, npm('tar')), { packages: base, files })).toEqual({
      group: 'base',
      today: '7.4.3',
    });
    // a global package the Dockerfile installs: a tree the base doesn't ship
    expect(groupOf(lang('pm2', '5.3.0', '5.3.1', 'usr/local/lib/node_modules/pm2/package.json'), { packages: base, files })).toEqual({
      group: 'ours',
    });
  });
});

describe("found by Trivy: its report on today's base decides, whatever the versions", () => {
  // the image on alpine 3.20, today's base on 3.25: 3.20's fixed versions say nothing of 3.25's
  const report: TrivyReport = {
    SchemaVersion: 2,
    Results: [
      {
        Target: 'node:22-alpine (alpine 3.25.1)',
        Class: 'os-pkgs',
        Type: 'alpine',
        Packages: [
          {
            ID: 'busybox@1.38.0-r9',
            Name: 'busybox',
            Version: '1.38.0-r9',
            SrcName: 'busybox',
            SrcVersion: '1.38.0-r9',
            Identifier: { PURL: 'pkg:apk/alpine/busybox@1.38.0-r9' },
          },
        ],
        Vulnerabilities: [
          {
            VulnerabilityID: 'CVE-2026-38753',
            PkgID: 'busybox@1.38.0-r9',
            PkgName: 'busybox',
            InstalledVersion: '1.38.0-r9',
            Severity: 'MEDIUM',
          },
        ],
      },
      {
        Target: 'Node.js',
        Class: 'lang-pkgs',
        Type: 'node-pkg',
        Packages: [{ Name: 'tar', Version: '7.5.22', FilePath: 'usr/local/lib/node_modules/npm/node_modules/tar/package.json' }],
        Vulnerabilities: [
          {
            VulnerabilityID: 'CVE-2026-140118',
            PkgName: 'tar',
            PkgPath: 'usr/local/lib/node_modules/npm/node_modules/tar/package.json',
            InstalledVersion: '7.5.22',
            Severity: 'HIGH',
          },
        ],
      },
    ],
  };
  const today = { packages: basePackages(report), files: baseFiles(report), vulnerable: baseVulnerabilities(report), sameRelease: false };
  const os = (rule: string, fixedIn: string) => ({ ...finding('b', 'busybox', '1.36.1-r29', fixedIn), rule });
  const tar = (rule: string, fixedIn: string) => {
    const f = { ...finding('t', 'tar', '6.2.1', fixedIn, 'npm'), rule };
    return { ...f, package: { ...f.package!, paths: ['usr/local/lib/node_modules/npm/node_modules/tar/package.json'] } };
  };

  it('each advisory with its source package or its copy', () => {
    expect([...today.vulnerable]).toEqual([
      'CVE-2026-38753\0busybox',
      'CVE-2026-140118\0usr/local/lib/node_modules/npm/node_modules/tar/package.json',
    ]);
  });

  it("still reported: today's base still has it, though its version is past the image's fixed one; not reported: cleared", () => {
    expect(groupOf(os('CVE-2026-38753', '1.36.1-r31'), today, true)).toEqual({ group: 'base', today: '1.38.0-r9' });
    expect(groupOf(os('CVE-2026-0001', '1.36.1-r31'), today, true)).toEqual({ group: 'rebuild', today: '1.38.0-r9' });
    expect(groupOf(tar('CVE-2026-140118', '6.2.2'), today, true)).toEqual({ group: 'base', today: '7.5.22' });
    expect(groupOf(tar('CVE-2026-0002', '7.5.19'), today, true)).toEqual({ group: 'rebuild', today: '7.5.22' });
  });

  it('found by Docker Scout only: an OS package not told across releases; a language package by version', () => {
    expect(groupOf(os('CVE-2026-0001', '1.36.1-r31'), today)).toBeUndefined();
    expect(groupOf(os('CVE-2026-0001', '1.36.1-r31'), { ...today, sameRelease: true })).toEqual({ group: 'rebuild', today: '1.38.0-r9' });
    expect(groupOf(tar('CVE-2026-0002', '7.5.19'), today)).toEqual({ group: 'rebuild', today: '7.5.22' });
  });

  it('the release an OS names', () => {
    expect(releaseOf('alpine 3.24.4')).toBe('alpine 3.24');
    expect(releaseOf('alpine 3.16.3, past its end of life')).toBe('alpine 3.16');
    expect(releaseOf('debian 12.11')).toBe('debian 12');
    expect(releaseOf('ubuntu 24.04')).toBe('ubuntu 24.04');
    expect(releaseOf(undefined)).toBeUndefined();
  });
});

describe('copyKey', () => {
  it('a file as it is; a Python distribution by its site-packages and normalised name, whatever its version', () => {
    expect(copyKey('/usr/local/lib/node_modules/npm/package.json')).toBe('usr/local/lib/node_modules/npm/package.json');
    expect(copyKey('usr/local/lib/python3.13/site-packages/pip-24.0.dist-info/METADATA')).toBe(
      'usr/local/lib/python3.13/site-packages/pip',
    );
    expect(copyKey('usr/local/lib/python3.13/site-packages/pip-25.3.dist-info/METADATA')).toBe(
      'usr/local/lib/python3.13/site-packages/pip',
    );
    expect(copyKey('usr/lib/python3/site-packages/Jinja2-3.1.4.egg-info/PKG-INFO')).toBe('usr/lib/python3/site-packages/jinja2');
  });

  it("today's base with a newer pip: the image's older one is the base's, cleared", () => {
    const report: TrivyReport = {
      SchemaVersion: 2,
      Results: [
        {
          Target: 'Python',
          Class: 'lang-pkgs',
          Type: 'python-pkg',
          Packages: [{ Name: 'pip', Version: '25.3', FilePath: 'usr/local/lib/python3.13/site-packages/pip-25.3.dist-info/METADATA' }],
        },
      ],
    };
    const pip = finding('p', 'pip', '24.0', '25.3', 'pypi');
    const old = { ...pip, package: { ...pip.package!, paths: ['usr/local/lib/python3.13/site-packages/pip-24.0.dist-info/METADATA'] } };
    expect(groupOf(old, { packages: new Map(), files: baseFiles(report) })).toEqual({ group: 'rebuild', today: '25.3' });
  });
});

describe('compareWithBase', () => {
  it("a language package the base ships: cleared by a rebuild, or still in today's base with where; the app's keeps its fix", () => {
    const c: BaseComparison = {
      image: 'shop:latest',
      dockerfile: 'Dockerfile',
      base: { image: 'node:26-alpine', pull: 'node:26-alpine', line: 1, pinned: false },
      packages: new Map(),
      files: new Map([
        ['usr/local/lib/node_modules/npm/node_modules/glob/package.json', { name: 'glob', version: '10.5.0' }],
        ['usr/local/lib/node_modules/npm/node_modules/tar/package.json', { name: 'tar', version: '7.4.3' }],
      ]),
    };
    const at = (f: SecurityFinding, ...paths: string[]) => ({ ...f, package: { ...f.package!, paths } });
    const [glob, tar, qs, note] = compareWithBase(
      [
        at(finding('g', 'glob', '10.4.2', '10.5.0', 'npm'), 'usr/local/lib/node_modules/npm/node_modules/glob/package.json'),
        at(finding('t', 'tar', '7.4.3', '7.5.1', 'npm'), 'usr/local/lib/node_modules/npm/node_modules/tar/package.json'),
        at(finding('q', 'qs', '6.7.0', '6.7.3', 'npm'), 'app/node_modules/qs/package.json'),
      ],
      [c],
    );
    expect(glob.fix).toMatch(/^Cleared by rebuilding on today's node:26-alpine, which has glob 10\.5\.0 \(image-/);
    expect(tar.fix).toBe(
      "Today's node:26-alpine still ships tar 7.4.3 (usr/local/lib/node_modules/npm/node_modules/tar/package.json), still affected (fixed in 7.5.1): leave what ships it out of the final stage when the app doesn't need it (the npm a Node.js image carries, run only at build time), or move to a tag that has the fix, then re-scan.",
    );
    expect(qs.fix).toBe('the scanner’s advice');
    expect(note.title).toBe('node:26-alpine has moved on: rebuilding clears 1 of 3 vulnerabilities in shop:latest');
  });

  const comparison: BaseComparison = {
    image: 'shop:latest',
    dockerfile: 'Dockerfile',
    base: { image: 'node:26-alpine', pull: 'node:26-alpine', line: 14, pinned: false },
    packages: new Map([
      ['busybox', '1.38.0-r13'],
      ['openssl', '3.5.4-r0'],
    ]),
    os: 'alpine 3.25.1',
    sameRelease: true,
  };
  const note = noteIdOf(comparison);
  const findings = [
    finding('1', 'busybox', '1.37.0-r35', '1.38.0-r10'),
    finding('2', 'busybox', '1.37.0-r35', '1.38.0-r2'),
    finding('3', 'openssl', '3.5.3-r0', '3.5.5-r0'),
    finding('4', 'curl', '8.14.1-r0', '8.14.1-r2'),
    finding('5', 'glob', '10.4.5', '10.5.0', 'npm'),
    finding('6', 'openssl', '3.5.3-r0'),
  ];
  const out = compareWithBase(findings, [comparison]);
  const byId = (id: string) => out.find((f) => f.id === id)!;

  it('each OS package finding with the fix of its group; a language package, or no fix yet, keeps its own', () => {
    expect(byId('1').fix).toBe(
      `Cleared by rebuilding on today's node:26-alpine, which has busybox 1.38.0-r13 (${note}): scanboard --build, then re-scan. No change to the Dockerfile.`,
    );
    expect(byId('3').fix).toBe(
      "Today's node:26-alpine still has openssl 3.5.4-r0, still affected (fixed in 3.5.5-r0): upgrade it in Dockerfile (apk upgrade --no-cache openssl), or move to a tag that has the fix, then re-scan.",
    );
    expect(byId('4').fix).toMatch(/^Not from node:26-alpine: a step of Dockerfile installs it\. Fixed in curl 8\.14\.1-r2: /);
    expect(byId('5').fix).toBe('the scanner’s advice');
    expect(byId('6').fix).toBe('the scanner’s advice');
  });

  it('one note at the FROM line while a rebuild clears any: a note, no package, its ID by the image and the reference', () => {
    expect(out).toHaveLength(7);
    expect(byId(note)).toEqual({
      id: note,
      check: 'image',
      severity: 'note',
      area: 'image',
      rule: 'image/base-refresh',
      title: 'node:26-alpine has moved on: rebuilding clears 2 of 6 vulnerabilities in shop:latest',
      location: 'Dockerfile:14',
      file: 'Dockerfile',
      line: 14,
      fix: "Rebuild on today's node:26-alpine (scanboard --build, which pulls it), then re-scan: no change to the Dockerfile.",
      fixable: true,
      details: "today's node:26-alpine: alpine 3.25.1 · clears 1, 2",
    });
    // a public API: suppressions refer to it; the line and the digest aren't in it
    expect(note).toBe('image-deb4dbae');
    const moved = { ...comparison, base: { ...comparison.base, line: 20, image: `node:26-alpine@sha256:${'b'.repeat(64)}`, pinned: true } };
    expect(noteIdOf(moved)).toBe(note);
  });

  it('pinned by digest: the digest to move; nothing cleared, no note; no comparison, nothing changed', () => {
    const pinned = { ...comparison, base: { ...comparison.base, pinned: true } };
    const [first, ...rest] = compareWithBase(findings, [pinned]);
    expect(first.fix).toMatch(/^Cleared by moving Dockerfile's pinned digest of node:26-alpine to its current one, /);
    expect(rest.at(-1)).toMatchObject({
      title: 'node:26-alpine has moved on from the pinned digest: moving it clears 2 of 6 vulnerabilities in shop:latest',
    });
    expect(compareWithBase(findings.slice(2), [comparison])).toHaveLength(4);
    expect(compareWithBase(findings, [])).toBe(findings);
  });

  it('several images: each its note; a finding sorted differently in two images keeps its fix', () => {
    const worker: BaseComparison = { ...comparison, image: 'worker:latest', dockerfile: 'worker/Dockerfile', packages: new Map() };
    const both = { ...finding('1', 'busybox', '1.37.0-r35', '1.38.0-r10'), location: 'shop:latest, worker:latest: apk/busybox@1.37.0-r35' };
    const out2 = compareWithBase([both], [comparison, worker]);
    expect(out2[0].fix).toBe('the scanner’s advice'); // a rebuild clears it in shop, worker's own steps install it
    expect(out2.slice(1).map((f) => f.title)).toEqual([
      'node:26-alpine has moved on: rebuilding clears 1 of 1 vulnerability in shop:latest',
    ]);
  });
});
