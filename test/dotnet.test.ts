/**
 * .NET projects (src/dotnet.mts, fromDotnetAudit in src/findings.mts, the test-project defaults in src/config.mts):
 * `dotnet list package --vulnerable` merged per advisory and package, test projects told apart, fixed versions from
 * OSV, on output recorded from the real tools (test/samples/).
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { defaultsFor, dotnetTestDirs } from '../src/config.mjs';
import { advisoryOf, dotnetVulnerabilities, isTestProject, type DotnetListReport } from '../src/dotnet.mjs';
import { areaOfFile, fromDotnetAudit } from '../src/findings.mjs';
import { parseOsv, type OsvInfo } from '../src/osv.mjs';

const sample = (f: string) => readFileSync(join(import.meta.dirname, 'samples', f), 'utf8');
const report = JSON.parse(sample('dotnet-list-vulnerable.json')) as DotnetListReport;
const vulns = dotnetVulnerabilities(report);
const isTest = (file: string) => /\.Tests\.csproj$/.test(file);
const relative = (file: string) => file.replace(/^C:\/repo\//, '');
const osv = new Map<string, OsvInfo | null>([['GHSA-5crp-9r3c-p9vr', parseOsv(JSON.parse(sample('osv-GHSA-5crp-9r3c-p9vr.json')))]]);

describe('dotnet list package --vulnerable', () => {
  it('the GHSA from the advisory URL', () => {
    expect(advisoryOf('https://github.com/advisories/GHSA-5crp-9r3c-p9vr')).toBe('GHSA-5crp-9r3c-p9vr');
    expect(advisoryOf('https://example.invalid/advisory/42')).toBe('https://example.invalid/advisory/42');
  });

  it('one entry per advisory and package, with every project; direct when any project references it', () => {
    const azure = vulns.filter((v) => v.package === 'Azure.Identity');
    expect(azure.map((v) => v.advisory).sort()).toEqual(['GHSA-5mfx-4wcx-rv27', 'GHSA-m5vv-6r4h-3vj9', 'GHSA-wvxc-855f-jvrv']);
    expect(azure[0].projects).toHaveLength(2); // the app's, inherited by the test project
    expect(azure[0].direct).toBe(false);
    const sqlClient = vulns.find((v) => v.package === 'Microsoft.Data.SqlClient')!;
    expect(sqlClient.direct).toBe(true); // direct in the app, transitive in the tests
    expect(sqlClient).toMatchObject({ severity: 'High', version: '5.1.0', frameworks: ['net11.0'] });
  });

  it('test projects: IsTestProject, or the test SDK as xunit, nunit and mstest templates reference it', () => {
    expect(
      isTestProject('<Project><ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.14.1" /></ItemGroup></Project>'),
    ).toBe(true);
    expect(isTestProject('<PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup>')).toBe(true);
    expect(isTestProject('<Project Sdk="Microsoft.NET.Sdk.Web"><PackageReference Include="Newtonsoft.Json" /></Project>')).toBe(false);
  });
});

describe('dotnet findings', () => {
  const findings = fromDotnetAudit(vulns, isTest, relative, osv, 'dotnet Shop.slnx');
  const of = (name: string) => findings.filter((f) => f.package?.name === name);

  it('a dev dependency only when test projects alone use it', () => {
    expect(of('System.Text.Json').every((f) => f.area === 'dev-dependency')).toBe(true);
    expect(of('Azure.Identity').every((f) => f.area === 'prod-dependency')).toBe(true);
    expect(of('Newtonsoft.Json')[0].area).toBe('prod-dependency');
  });

  it("NuGet's severity; fixed version and title from OSV; fix advice for direct and transitive references", () => {
    const newtonsoft = of('Newtonsoft.Json')[0];
    expect(newtonsoft).toMatchObject({
      check: 'audit',
      severity: 'high',
      rule: 'GHSA-5crp-9r3c-p9vr',
      title: 'Improper Handling of Exceptional Conditions in Newtonsoft.Json',
      location: 'Newtonsoft.Json@12.0.1',
      package: { name: 'Newtonsoft.Json', version: '12.0.1', ecosystem: 'nuget', fixedIn: '13.0.1' },
      fixable: true,
      url: 'https://github.com/advisories/GHSA-5crp-9r3c-p9vr',
    });
    expect(newtonsoft.score).toBeGreaterThan(0);
    expect(newtonsoft.cwe).toEqual(['CWE-755']); // OSV's GHSA record names it
    expect(newtonsoft.fix).toMatch(/^Update the PackageReference to Newtonsoft\.Json 13\.0\.1/);
    expect(newtonsoft.details).toMatch(/^direct dependency of Shop\.Api\/Shop\.Api\.csproj/);
    const azure = of('Azure.Identity')[0];
    expect(azure.severity).toMatch(/medium|high/); // Moderate or High in NuGet's report
    expect(azure.details).toMatch(/^transitive dependency of Shop\.Api\.Tests\/.*, Shop\.Api\//);
    expect(azure.fix).toMatch(/^No fixed version known \(OSV unreachable\)/); // not in this test's OSV map
    const transitive = fromDotnetAudit(
      vulns,
      isTest,
      relative,
      new Map([
        [
          'GHSA-5mfx-4wcx-rv27',
          { ...osv.get('GHSA-5crp-9r3c-p9vr')!, fixed: [{ ecosystem: 'NuGet', name: 'Azure.Identity', versions: ['1.11.4'] }] },
        ],
      ]),
      'x',
    ).find((f) => f.rule === 'GHSA-5mfx-4wcx-rv27')!;
    expect(transitive.fix).toMatch(
      /^Upgrade the package that pulls in Azure\.Identity to a release with 1\.11\.4 or later; if there's none yet, add a direct PackageReference/,
    );
  });

  it('IDs: one per advisory and package, case-insensitive names, distinct from other ecosystems', () => {
    expect(new Set(findings.map((f) => f.id)).size).toBe(findings.length);
    expect(findings.every((f) => /^audit-[0-9a-f]{8}$/.test(f.id))).toBe(true);
    const upper = fromDotnetAudit(
      vulns.map((v) => ({ ...v, package: v.package.toUpperCase() })),
      isTest,
      relative,
      osv,
      'x',
    );
    expect(upper.map((f) => f.id)).toEqual(findings.map((f) => f.id));
  });
});

describe('dotnet defaults', () => {
  it("the test projects' folders count as tests, under the dotnet project", () => {
    const root = mkdtempSync(join(tmpdir(), 'scanboard-dotnet-'));
    try {
      for (const [file, text] of [
        ['api/Shop.slnx', '<Solution />'],
        ['api/Shop.Api/Shop.Api.csproj', '<Project Sdk="Microsoft.NET.Sdk.Web" />'],
        ['api/Shop.Api.Tests/Shop.Api.Tests.csproj', '<PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.14.1" />'],
        ['other/Lib.Tests/Lib.Tests.csproj', '<IsTestProject>true</IsTestProject>'], // not under a dotnet project
      ]) {
        mkdirSync(join(root, file, '..'), { recursive: true });
        writeFileSync(join(root, file), text);
      }
      const projects = [{ type: 'dotnet' as const, path: 'api/Shop.slnx' }];
      const files = [
        'api/Shop.slnx',
        'api/Shop.Api/Shop.Api.csproj',
        'api/Shop.Api.Tests/Shop.Api.Tests.csproj',
        'other/Lib.Tests/Lib.Tests.csproj',
      ];
      const testDirs = dotnetTestDirs(root, files, projects);
      expect(testDirs).toEqual(['api/Shop.Api.Tests']);
      const d = defaultsFor(projects, testDirs);
      expect(d.areas).toEqual({ app: ['api/'], scripts: [], tests: ['api/Shop.Api.Tests/'] });
      expect(areaOfFile('api/Shop.Api.Tests/JsonTests.cs', d.areas)).toBe('tests');
      expect(areaOfFile('api/Shop.Api/Program.cs', d.areas)).toBe('app');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
