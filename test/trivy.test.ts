/**
 * The image check's Trivy scanner (src/trivy.mts, fromTrivy in src/findings.mts): `trivy image --format json` turned into findings,
 * on a report recorded from Trivy 0.76.2 on an image built FROM node:18.12-alpine3.16 with an express 4.17.1 app
 * (test/samples/trivy-image.json: a few of its 102 vulnerabilities, without the package lists).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromTrivy } from '../src/findings.mjs';
import { checkTrivyReport, TRIVY_IMAGE, trivyOs, trivyVulnerabilities, type TrivyReport } from '../src/trivy.mjs';

const report = JSON.parse(readFileSync(join(import.meta.dirname, 'samples', 'trivy-image.json'), 'utf8')) as TrivyReport;
const findings = fromTrivy(report, 'shop:local');
const byId = (id: string) => findings.find((f) => f.id === id);

describe('trivy report', () => {
  it('only a schema 2 report is one: an error or another shape never reads as clean', () => {
    expect(checkTrivyReport(report)).toBe(report);
    // a clean image: no Results, or results without vulnerabilities
    expect(checkTrivyReport({ SchemaVersion: 2 })).toMatchObject({ SchemaVersion: 2 });
    expect(checkTrivyReport({ SchemaVersion: 2, Results: null })).toMatchObject({ SchemaVersion: 2 });
    expect(checkTrivyReport({ SchemaVersion: 1, Results: [] })).toMatch(/schema 1, expected 2/);
    expect(checkTrivyReport({ SchemaVersion: 2, Results: {} })).toMatch(/not a list/);
    expect(checkTrivyReport([])).toMatch(/not a JSON object/);
    expect(checkTrivyReport(null)).toMatch(/not a JSON object/);
  });

  it('names the OS, and says when it is past its end of life', () => {
    expect(trivyOs(report)).toBe('alpine 3.16.3, past its end of life');
    expect(trivyOs({ SchemaVersion: 2, Metadata: { OS: { Family: 'debian', Name: '12.8' } } })).toBe('debian 12.8');
    expect(trivyOs({ SchemaVersion: 2 })).toBeUndefined();
  });

  it('lists every vulnerability with the result it was found in', () => {
    const all = trivyVulnerabilities(report);
    expect(all).toHaveLength(10);
    expect(all.filter((x) => x.result.Class === 'os-pkgs')).toHaveLength(3);
    expect(trivyVulnerabilities({ SchemaVersion: 2, Results: [{ Target: 'x', Vulnerabilities: null }] })).toEqual([]);
  });

  it('runs a release pinned by digest, never a tag alone', () => {
    expect(TRIVY_IMAGE).toMatch(/^aquasec\/trivy:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$/);
  });
});

describe('fromTrivy', () => {
  it('one finding per vulnerability and package version, however many copies the image has', () => {
    expect(findings).toHaveLength(9);
    // brace-expansion 1.1.11 twice inside npm (under node-gyp and rimraf): one finding, both files
    const copies = byId('image-d7d77c3e')!;
    expect(copies).toMatchObject({ rule: 'CVE-2026-102276', package: { name: 'brace-expansion', version: '1.1.11', fixedIn: '1.1.19' } });
    expect(copies.details).toMatch(/node-gyp\/node_modules\/brace-expansion.*rimraf\/node_modules\/brace-expansion/);
    // 2.0.1, the same advisory: its own finding, its own fix
    expect(byId('image-4535ef69')).toMatchObject({ package: { version: '2.0.1', fixedIn: '2.1.5' } });
    expect(new Set(findings.map((f) => f.id)).size).toBe(findings.length);
    expect(findings.some((f) => f.cwe?.includes('CWE-787'))).toBe(true); // Trivy's CweIDs
    for (const f of findings) expect(f).toMatchObject({ check: 'image', area: 'image', id: expect.stringMatching(/^image-[0-9a-f]{8}$/) });
  });

  it("an OS package: Trivy's severity, the score of the source it rated with, a rebuild or apk upgrade", () => {
    const f = byId('image-132dad09')!;
    expect(f).toMatchObject({
      severity: 'high',
      score: 7.4,
      rule: 'CVE-2023-0286',
      location: 'shop:local: apk/libcrypto1.1@1.1.1s-r0',
      package: {
        ecosystem: 'apk',
        name: 'libcrypto1.1',
        version: '1.1.1s-r0',
        fixedIn: '1.1.1t-r0',
        purl: 'pkg:apk/alpine/libcrypto1.1@1.1.1s-r0?arch=x86_64&distro=3.16.3',
      },
      fixable: true,
      url: 'https://avd.aquasec.com/nvd/cve-2023-0286',
    });
    expect(f.title).toMatch(/^CVE-2023-0286 in libcrypto1\.1 1\.1\.1s-r0: /);
    expect(f.fix).toMatch(/docker build --pull.*apk upgrade/);
    expect(f.details).toBe('');
  });

  it('the lowest fixed version above the installed one, from the list of fixed release lines', () => {
    expect(byId('image-fa6858bb')!.package).toMatchObject({ name: 'qs', version: '6.7.0', fixedIn: '6.7.3' });
    expect(byId('image-2b33e39e')!.package).toMatchObject({ name: 'tar', version: '6.1.11', fixedIn: '7.5.19' });
  });

  it("an app dependency: upgrade it; one inside the base image's npm: a newer base image", () => {
    expect(byId('image-450fc09d')!.fix).toMatch(/^Upgrade express to 4\.19\.2 \(via the dependency that ships it\)/);
    const bundled = byId('image-2b33e39e')!;
    expect(bundled.severity).toBe('critical');
    expect(bundled.fix).toMatch(/inside the npm that the Node\.js base image ships: rebuild on a newer base image/);
  });

  it('no fixed version: not fixable, and said so', () => {
    const f = byId('image-f6a51a01')!;
    expect(f).toMatchObject({ rule: 'CVE-2024-29415', fixable: false, package: { name: 'ip', fixedIn: undefined } });
    expect(f.fix).toMatch(/^No fixed version yet/);
  });

  it("a distribution's won't fix, a severity Trivy doesn't know, a package without a purl", () => {
    const [f] = fromTrivy(
      {
        SchemaVersion: 2,
        Results: [
          {
            Target: 'shop:local (debian 12.8)',
            Class: 'os-pkgs',
            Type: 'debian',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2023-0001',
                PkgName: 'libfoo',
                InstalledVersion: '1.0-1',
                Status: 'will_not_fix',
                Severity: 'UNKNOWN',
                SeveritySource: 'nvd',
                CVSS: { nvd: { V3Score: 9.1 } },
              },
            ],
          },
        ],
      },
      'shop:local',
    );
    expect(f).toMatchObject({
      severity: 'critical', // from the score
      score: 9.1,
      fixable: false,
      location: 'shop:local: debian/libfoo@1.0-1',
      details: 'status: will not fix',
    });
    expect(f.fix).toMatch(/won't fix it in libfoo/);
  });
});
