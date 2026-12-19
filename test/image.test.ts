/**
 * The image check's findings (src/findings.mts: imageKey, mergeImageScans; src/trivy.mts: trivySourcePackage): Docker
 * Scout's and Trivy's reports on the same image as one list. Recorded from both on the node-npm sample's image
 * (node 22 on Alpine 3.21, an express 4.17.1 app), trimmed to five CVEs: test/samples/image-scout.sarif (Scout 1.28.0)
 * and test/samples/image-trivy.json (Trivy 0.76.2, with its package lists).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  fromScout,
  fromTrivy,
  imageKey,
  mergeImageFindings,
  mergeImageScans,
  type ScoutSarif,
  type SecurityFinding,
} from '../src/findings.mjs';
import { trivySourcePackage, trivyVulnerabilities, type TrivyReport } from '../src/trivy.mjs';

const sample = (name: string) => JSON.parse(readFileSync(join(import.meta.dirname, 'samples', name), 'utf8')) as unknown;
const trivyReport = sample('image-trivy.json') as TrivyReport;
const scout = fromScout(sample('image-scout.sarif') as ScoutSarif, 'shop:1');
const trivy = fromTrivy(trivyReport, 'shop:1');
const both = mergeImageScans([
  { scanner: 'scout', findings: scout },
  { scanner: 'trivy', findings: trivy },
]);
const named = (fs: SecurityFinding[], rule: string, pkg: string) => fs.find((f) => f.rule === rule && f.package?.name === pkg)!;

describe('one key for both scanners', () => {
  it('the advisory and the package URL: qualifiers, percent-encoding and a Debian epoch left out', () => {
    // what each tool writes for the same package
    expect(imageKey('CVE-1', 'pkg:apk/alpine/musl@1.2.5-r9?os_name=alpine&os_version=3.21')).toBe(
      imageKey('CVE-1', 'pkg:apk/alpine/musl@1.2.5-r9?arch=x86_64&distro=3.21.3'),
    );
    expect(imageKey('CVE-1', 'pkg:npm/%40babel/core@7.0.0')).toBe('CVE-1\0pkg:npm/@babel/core@7.0.0');
    expect(imageKey('CVE-1', 'pkg:deb/debian/perl@5.36.0-7%2Bdeb12u4?os_distro=bookworm')).toBe(
      'CVE-1\0pkg:deb/debian/perl@5.36.0-7+deb12u4',
    );
    expect(imageKey('CVE-1', 'pkg:deb/debian/util-linux@1%3A2.38.1-5')).toBe(imageKey('CVE-1', 'pkg:deb/debian/util-linux@2.38.1-5'));
    // another advisory, another key
    expect(imageKey('CVE-2', 'pkg:npm/qs@6.7.0')).not.toBe(imageKey('CVE-1', 'pkg:npm/qs@6.7.0'));
    // a malformed escape: kept as written
    expect(imageKey('CVE-1', 'pkg:npm/x%zz@1')).toBe('CVE-1\0pkg:npm/x%zz@1');
  });

  it('an OS package by its source package, as Scout names it; a language package, or a report without sources, as it is', () => {
    const [ssl] = trivyVulnerabilities(trivyReport).filter((x) => x.v.PkgName === 'libssl3');
    expect(trivySourcePackage(ssl.v, ssl.result)).toEqual({
      name: 'openssl',
      version: '3.3.3-r0',
      purl: 'pkg:apk/alpine/openssl@3.3.3-r0',
    });
    // Debian: the revision apart from the version, the epoch never in the key
    const deb = {
      Target: 'x (debian 12)',
      Class: 'os-pkgs',
      Packages: [
        { ID: 'bsdutils@1:2.38.1-5+deb12u3', Name: 'bsdutils', SrcName: 'util-linux', SrcVersion: '2.38.1', SrcRelease: '5+deb12u3' },
      ],
    };
    const v = {
      VulnerabilityID: 'CVE-1',
      PkgID: 'bsdutils@1:2.38.1-5+deb12u3',
      PkgName: 'bsdutils',
      PkgIdentifier: { PURL: 'pkg:deb/debian/bsdutils@2.38.1-5%2Bdeb12u3?arch=amd64&epoch=1&distro=debian-12.15' },
      InstalledVersion: '1:2.38.1-5+deb12u3',
      Severity: 'LOW',
    };
    expect(trivySourcePackage(v, deb)?.purl).toBe('pkg:deb/debian/util-linux@2.38.1-5%2Bdeb12u3');
    expect(trivySourcePackage(v, { ...deb, Packages: undefined })).toBeUndefined();
    const [glob] = trivyVulnerabilities(trivyReport).filter((x) => x.v.PkgName === 'glob');
    expect(trivySourcePackage(glob.v, glob.result)).toBeUndefined();
  });

  it("Trivy: OpenSSL's CVE once, in openssl, its binary packages in the details; IDs pinned as 0.10.0 computes them", () => {
    const openssl = trivy.filter((f) => f.rule === 'CVE-2026-31789');
    expect(openssl).toHaveLength(1);
    expect(openssl[0]).toMatchObject({
      check: 'image',
      title: expect.stringMatching(/^CVE-2026-31789 in openssl 3\.3\.3-r0: /),
      location: 'shop:1: apk/openssl@3.3.3-r0',
      package: { ecosystem: 'apk', name: 'openssl', version: '3.3.3-r0', fixedIn: '3.3.7-r0', purl: 'pkg:apk/alpine/openssl@3.3.3-r0' },
    });
    expect(openssl[0].details).toMatch(/^packages: libcrypto3, libssl3/);
    // the source package built only itself and a sibling: both named
    expect(named(trivy, 'CVE-2026-107891', 'musl').details).toMatch(/^packages: musl, musl-utils/);
    // Alpine's revisions compared as numbers: r12 is above r9
    expect(named(trivy, 'CVE-2026-107891', 'musl').package?.fixedIn).toBe('1.2.5-r12');
    expect(trivy.map((f) => f.id)).toEqual(['image-8e3059ac', 'image-b13a3707', 'image-b1e5da7d', 'image-fa6858bb']);
  });

  it('the same CVE in the same package has one ID, whichever scanner found it', () => {
    const shared = trivy.map((f) => f.id).filter((id) => scout.some((s) => s.id === id));
    expect(shared).toEqual(trivy.map((f) => f.id));
    expect(scout.map((f) => f.id)).toEqual([
      'image-35e2149f',
      'image-7b61b437',
      'image-fa6858bb',
      'image-b1e5da7d',
      'image-b13a3707',
      'image-8e3059ac',
    ]);
  });
});

describe('mergeImageScans', () => {
  it('found by both: one finding, saying so; one only Scout found: its own, saying so', () => {
    expect(both).toHaveLength(6);
    expect(new Set(both.map((f) => f.id)).size).toBe(6);
    expect(named(both, 'CVE-2026-31789', 'openssl').details).toMatch(
      /^found by Docker Scout and Trivy · packages: libcrypto3, libssl3 · affected: <3\.3\.7-r0$/,
    );
    // an OS package Trivy doesn't list: often fixed only in a newer release of the distribution
    expect(named(both, 'CVE-2025-60876', 'busybox').details).toMatch(
      /^found by Docker Scout only: Trivy, which reads the distribution's own security data, doesn't list it · /,
    );
    expect(named(both, 'CVE-2022-24999', 'express').details).toMatch(/^found by Docker Scout only · /);
    // one scanner ran: which one, no "only"
    const alone = mergeImageScans([{ scanner: 'trivy', findings: trivy }]);
    expect(alone).toHaveLength(4);
    expect(alone[0].details).toMatch(/^found by Trivy · /);
  });

  it("Trivy's title and link (no login), the lowest fixed version either names", () => {
    const glob = named(both, 'CVE-2025-64756', 'glob');
    expect(glob.title).toMatch(/^CVE-2025-64756 in glob 10\.4\.2: /);
    expect(glob.url).toBe('https://avd.aquasec.com/nvd/cve-2025-64756');
    // Scout names 11.1.0, Trivy 10.5.0: the smaller step
    expect(named(scout, 'CVE-2025-64756', 'glob').package?.fixedIn).toBe('11.1.0');
    expect(glob).toMatchObject({ fixable: true, package: { fixedIn: '10.5.0' } });
    expect(glob.fix).toMatch(/10\.5\.0, inside the npm that the Node\.js base image ships/);
  });

  it("an OS package: the distribution's severity and fixed version; Scout's fixed version only when it names none", () => {
    const rated = (s: SecurityFinding, t: SecurityFinding) =>
      mergeImageScans([
        { scanner: 'scout', findings: [s] },
        { scanner: 'trivy', findings: [t] },
      ])[0];
    const s = named(scout, 'CVE-2026-31789', 'openssl');
    const t = named(trivy, 'CVE-2026-31789', 'openssl');
    // Scout rates higher: Alpine's (Trivy's) rating stands
    expect(rated({ ...s, severity: 'critical' }, { ...t, severity: 'medium', score: undefined })).toMatchObject({
      severity: 'medium',
      score: 9.8,
    });
    // the distribution names no fix: Scout's, said whose it is
    const noFix = rated(s, { ...t, fixable: false, package: { ...t.package!, fixedIn: undefined } });
    expect(noFix).toMatchObject({ fixable: true, package: { fixedIn: '3.3.7-r0' } });
    expect(noFix.details).toMatch(/the fixed version is Docker Scout's: the distribution's data names none/);
    // neither names one: not fixable
    expect(
      rated(
        { ...s, fixable: false, package: { ...s.package!, fixedIn: undefined } },
        { ...t, fixable: false, package: { ...t.package!, fixedIn: undefined } },
      ),
    ).toMatchObject({ fixable: false });
  });

  it('a language package: the higher severity of the two', () => {
    const s = named(scout, 'CVE-2022-24999', 'qs');
    const t = named(trivy, 'CVE-2022-24999', 'qs');
    const merged = (a: SecurityFinding, b: SecurityFinding) =>
      mergeImageScans([
        { scanner: 'scout', findings: [a] },
        { scanner: 'trivy', findings: [b] },
      ])[0].severity;
    expect(merged({ ...s, severity: 'critical' }, { ...t, severity: 'high' })).toBe('critical');
    expect(merged({ ...s, severity: 'low' }, { ...t, severity: 'high' })).toBe('high');
  });
});

describe("a language package's files", () => {
  it('every copy, from each scanner, without the leading slash; none for an OS package', () => {
    const glob = named(both, 'CVE-2025-64756', 'glob');
    expect(glob.package?.paths).toEqual(['usr/local/lib/node_modules/npm/node_modules/glob/package.json']);
    expect(named(scout, 'CVE-2025-64756', 'glob').package?.paths).toEqual(glob.package?.paths);
    expect(named(trivy, 'CVE-2025-64756', 'glob').package?.paths).toEqual(glob.package?.paths);
    expect(both.filter((f) => ['apk', 'deb', 'rpm'].includes(f.package?.ecosystem ?? '')).every((f) => !f.package?.paths)).toBe(true);
  });

  it('merged: the union of both scanners', () => {
    const at = (f: SecurityFinding, ...paths: string[]): SecurityFinding => ({ ...f, package: { ...f.package!, paths } });
    const glob = named(trivy, 'CVE-2025-64756', 'glob');
    const [merged] = mergeImageScans([
      { scanner: 'scout', findings: [at(glob, 'app/node_modules/glob/package.json')] },
      { scanner: 'trivy', findings: [glob] },
    ]);
    expect(merged.package?.paths).toEqual([
      'app/node_modules/glob/package.json',
      'usr/local/lib/node_modules/npm/node_modules/glob/package.json',
    ]);
    // and across images: each image's copies
    const web = { ...glob, location: glob.location.replace('shop:1', 'web:1') };
    const [two] = mergeImageFindings([
      { image: 'shop:1', findings: [glob] },
      { image: 'web:1', findings: [at(web, 'srv/node_modules/glob/package.json')] },
    ]);
    expect(two.location).toMatch(/^shop:1, web:1: /);
    expect(two.package?.paths).toEqual([
      'srv/node_modules/glob/package.json',
      'usr/local/lib/node_modules/npm/node_modules/glob/package.json',
    ]);
  });
});
