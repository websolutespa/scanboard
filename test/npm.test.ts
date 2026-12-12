/**
 * npm projects (src/npm.mts, fromNpmAudit in src/findings.mts): `npm audit --json` (report version 2) turned into
 * findings, on output recorded from npm 11 for a project with express 4.17.1 and, as dev dependencies, lodash 4.17.20
 * and mocha 8.0.0 (test/samples/npm-audit-all.json, npm-audit-prod.json with --omit=dev, and the lines of its
 * package-lock.json those reports point to).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromAudit, fromNpmAudit } from '../src/findings.mjs';
import {
  checkNpmReport,
  directDependents,
  fixedFromRange,
  installedVersions,
  npmAdvisories,
  type NpmAuditReport,
  type NpmVulnerability,
  type PackageLock,
} from '../src/npm.mjs';

const sample = <T>(f: string) => JSON.parse(readFileSync(join(import.meta.dirname, 'samples', f), 'utf8')) as T;
const all = sample<NpmAuditReport>('npm-audit-all.json');
const prod = sample<NpmAuditReport>('npm-audit-prod.json');
const lock = sample<PackageLock>('npm-package-lock.json');
const prodSources = new Set(npmAdvisories(prod).map((a) => a.source));

describe('npm audit report', () => {
  it("only npm 7+'s report is one: an error, npm 6's or pnpm's report never reads as clean", () => {
    expect(checkNpmReport(all)).toBe(all);
    expect(checkNpmReport({ auditReportVersion: 2, vulnerabilities: {}, metadata: {} })).toMatchObject({ vulnerabilities: {} });
    expect(checkNpmReport({ error: { code: 'ENOLOCK', summary: 'This command requires an existing lockfile.' } })).toMatch(
      /ENOLOCK.*requires an existing lockfile/,
    );
    expect(checkNpmReport({ advisories: {}, metadata: {} })).toMatch(/npm 6 format/);
    expect(checkNpmReport({ metadata: {} })).toMatch(/unexpected report/);
    expect(checkNpmReport('')).toMatch(/not a JSON object/);
  });

  it('each advisory once; the production run lists fewer', () => {
    expect(npmAdvisories(all)).toHaveLength(34);
    expect(prodSources.size).toBe(16);
  });

  it('the installed versions from package-lock.json; none without it', () => {
    expect(installedVersions(lock, ['node_modules/qs'])).toEqual(['6.7.0']);
    expect(installedVersions(lock, ['node_modules/mocha/node_modules/debug'])).toEqual(['3.2.6']);
    expect(installedVersions(undefined, ['node_modules/qs'])).toEqual([]);
    expect(installedVersions({ lockfileVersion: 1 }, ['node_modules/qs'])).toEqual([]);
  });

  it("the fixed version from the vulnerable range: a '<' bound, the lowest above what's installed; none from '<='", () => {
    expect(fixedFromRange('<4.17.21', ['4.17.20'])).toBe('4.17.21');
    expect(fixedFromRange('>=6.7.0 <6.7.3', ['6.7.0'])).toBe('6.7.3');
    expect(fixedFromRange('>=4.0.0 <=4.17.23', ['4.17.20'])).toBeUndefined();
    expect(fixedFromRange('<1.2.3 || >=2.0.0 <2.1.0', ['2.0.5'])).toBe('2.1.0');
    expect(fixedFromRange('<1.2.3 || >=2.0.0 <2.1.0', ['1.0.0', '2.0.5'])).toBe('2.1.0'); // one release for every copy
    expect(fixedFromRange('<1.2.3 || >=2.0.0 <2.1.0', [])).toBe('1.2.3');
    expect(fixedFromRange(undefined, [])).toBeUndefined();
  });

  it('the direct dependencies over a vulnerable package, up its effects', () => {
    expect(directDependents(all, 'qs')).toEqual(['express']); // qs < body-parser < express
    expect(directDependents(all, 'debug')).toEqual(['mocha']);
    expect(directDependents(all, 'express')).toEqual([]); // direct itself
  });
});

describe('npm findings', () => {
  const findings = fromNpmAudit(all, prodSources, lock);
  const of = (rule: string) => findings.find((f) => f.rule === rule)!;

  it('one per advisory and package; production as --omit=dev says', () => {
    expect(findings).toHaveLength(34);
    expect(findings.filter((f) => f.area === 'prod-dependency')).toHaveLength(16);
    expect(findings.filter((f) => f.cwe?.length).length).toBeGreaterThan(0);
    for (const f of findings) for (const c of f.cwe ?? []) expect(c).toMatch(/^CWE-\d+$/);
    expect(of('GHSA-hrpp-h998-j3pp')).toMatchObject({
      check: 'audit',
      severity: 'high',
      score: 7.5,
      area: 'prod-dependency',
      title: expect.stringMatching(/qs/),
      location: 'qs@6.7.0',
      package: { name: 'qs', version: '6.7.0', ecosystem: 'npm', fixedIn: '6.7.3', via: ['express'] },
      fixable: true,
      url: 'https://github.com/advisories/GHSA-hrpp-h998-j3pp',
    });
    expect(of('GHSA-35jh-r3h4-6jhm')).toMatchObject({ area: 'dev-dependency', location: 'lodash@4.17.20' });
  });

  it('the same ID as pnpm audit for the same advisory and package', () => {
    const pnpm = fromAudit(
      {
        advisories: {
          '1': {
            id: 1,
            module_name: 'lodash',
            severity: 'high',
            title: 'Command Injection in lodash',
            github_advisory_id: 'GHSA-35jh-r3h4-6jhm',
          },
        },
      },
      new Set(),
    );
    expect(of('GHSA-35jh-r3h4-6jhm').id).toBe(pnpm[0].id);
  });

  it('a direct dependency: its version; an inclusive range: the version npm audit fix would install', () => {
    expect(of('GHSA-rv95-896h-c2vc').fix).toBe('Upgrade express to 4.19.2 or later, then run the tests.');
    expect(of('GHSA-r5fr-rjxr-66jc')).toMatchObject({ package: { fixedIn: '4.18.1' } }); // >=4.0.0 <=4.17.23
  });

  it('a transitive one: the direct dependency npm audit fix upgrades', () => {
    expect(of('GHSA-hrpp-h998-j3pp').fix).toBe('Upgrade express to 4.22.3, which brings a fixed qs (6.7.3 or later). Then run the tests.');
    expect(of('GHSA-gxpj-cx7g-858c').fix).toMatch(/^Upgrade mocha to 8\.4\.0, which brings a fixed debug \(3\.2\.7 or later\)/);
    expect(of('GHSA-6pq8-jhm2-2vcw').fix).toBe('Upgrade express to 4.22.3, which brings a fixed qs. Then run the tests.');
  });

  const report = (v: Partial<NpmVulnerability>, over: Partial<NpmVulnerability> = {}): NpmAuditReport => ({
    auditReportVersion: 2,
    vulnerabilities: {
      leaf: {
        name: 'leaf',
        severity: 'moderate',
        isDirect: false,
        via: [
          {
            source: 9,
            name: 'leaf',
            title: 'Bad leaf',
            url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc',
            severity: 'moderate',
            range: '<2.0.0',
          },
        ],
        effects: ['top'],
        nodes: ['node_modules/leaf'],
        fixAvailable: false,
        ...v,
      },
      top: {
        name: 'top',
        severity: 'moderate',
        isDirect: true,
        via: ['leaf'],
        effects: [],
        nodes: ['node_modules/top'],
        fixAvailable: false,
        ...over,
      },
    },
  });
  const one = (r: NpmAuditReport) => fromNpmAudit(r, new Set([9]), { packages: { 'node_modules/leaf': { version: '1.5.0' } } })[0];

  it('a transitive one npm audit fix updates in place, or with --force past a major version', () => {
    expect(one(report({ fixAvailable: { name: 'leaf', version: '2.0.1' } })).fix).toBe(
      'Run npm audit fix: it updates leaf to 2.0.1 within the ranges its dependents allow. Then run the tests.',
    );
    expect(one(report({ fixAvailable: { name: 'top', version: '3.0.0', isSemVerMajor: true } })).fix).toBe(
      'Upgrade top to 3.0.0 (a new major version: read its changelog), which brings a fixed leaf (2.0.0 or later). Then run the tests.',
    );
  });

  it('a transitive one npm has no fix for: the dependency over it, or an override; no patched version at all', () => {
    const f = one(report({}));
    expect(f).toMatchObject({
      area: 'prod-dependency',
      location: 'leaf@1.5.0',
      fixable: true,
      package: { fixedIn: '2.0.0', via: ['top'] },
    });
    expect(f.fix).toBe(
      `Upgrade the dependency that pulls it in (top) to a release with leaf 2.0.0 or later; if there's none yet, add an override "leaf": "^2.0.0" in package.json's "overrides". Then run the tests.`,
    );
    const none = one(report({ via: [{ source: 9, name: 'leaf', title: 'Bad leaf', severity: 'critical', range: '*' }] }));
    expect(none).toMatchObject({ rule: 'npm-9', severity: 'critical', fixable: false });
    expect(none.fix).toMatch(/^No patched version yet/);
  });
});
