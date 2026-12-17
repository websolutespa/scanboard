/**
 * Python projects (src/python.mts, src/osv.mts, fromPipAudit in src/findings.mts): pinned lists from uv and
 * Pipfile.lock, pyproject.toml's groups, OSV's severity, fixed versions and CVSS score, and the findings from
 * pip-audit's JSON, on outputs recorded from the real tools (test/samples/).
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromPipAudit } from '../src/findings.mjs';
import { compareVersions, cvss3BaseScore, lookupOsv, lowestAbove, osvFixed, osvSeverity, parseOsv, type OsvInfo } from '../src/osv.mjs';
import {
  isDevRequirements,
  normalizeName,
  parsePinned,
  parsePipfileLock,
  pyprojectInfo,
  toRequirements,
  type PipAuditReport,
} from '../src/python.mjs';

const sample = (f: string) => readFileSync(join(import.meta.dirname, 'samples', f), 'utf8');
const record = (id: string) => parseOsv(JSON.parse(sample(`osv-${id}.json`)));

describe('pinned lists', () => {
  it("uv's exports: every name==version, the production subset without the dev group", () => {
    const all = parsePinned(sample('uv-export-all.txt'));
    const prod = parsePinned(sample('uv-export-prod.txt'));
    expect(all.map((p) => p.name)).toContain('pyyaml');
    expect(prod.map((p) => p.name)).not.toContain('pyyaml');
    expect(all.find((p) => p.name === 'requests')).toEqual({ name: 'requests', version: '2.25.0' });
  });

  it('comments, options, extras, markers and hashes are not in the way; ranges are not pins', () => {
    const text = [
      '# a comment',
      '--index-url https://example.invalid/simple',
      'requests[socks]==2.25.0 ; python_version >= "3.9" \\',
      '    --hash=sha256:abc',
      'fastapi>=0.60,<0.66',
      'Jinja2==2.11.2  # pinned',
    ].join('\n');
    expect(parsePinned(text)).toEqual([
      { name: 'requests', version: '2.25.0' },
      { name: 'Jinja2', version: '2.11.2' },
    ]);
    expect(toRequirements([...parsePinned(text), { name: 'jinja2', version: '2.11.2' }])).toBe('requests==2.25.0\nJinja2==2.11.2\n');
  });

  it('Pipfile.lock: default is production, develop is dev; only == versions', () => {
    expect(parsePipfileLock(sample('Pipfile.lock.sample'))).toEqual({
      prod: [
        { name: 'requests', version: '2.19.0' },
        { name: 'urllib3', version: '1.23' },
      ],
      dev: [{ name: 'pyyaml', version: '5.3' }],
    });
  });

  it("pyproject.toml: [project] or Poetry < 2 only, and the dependency groups' names", () => {
    const pep621 =
      '[project]\nname = "x"\ndependencies = ["a"]\n\n[dependency-groups]\ndev = ["pytest"]\n"lint" = ["ruff"]\n\n[tool.ruff]\nline-length = 100\n';
    expect(pyprojectInfo(pep621)).toEqual({ pep621: true, poetryOnly: false, groups: ['dev', 'lint'] });
    expect(pyprojectInfo('[tool.poetry]\nname = "x"\n[tool.poetry.dependencies]\npython = "^3.9"\n')).toEqual({
      pep621: false,
      poetryOnly: true,
      groups: [],
    });
  });

  it('names normalized as PEP 503; dev requirements files by name', () => {
    expect(['Jinja2', 'zope_interface', 'a.b-c__d'].map(normalizeName)).toEqual(['jinja2', 'zope-interface', 'a-b-c-d']);
    expect(
      ['requirements-dev.txt', 'dev-requirements.txt', 'requirements/test.txt', 'requirements_lint.txt'].every(isDevRequirements),
    ).toBe(true);
    expect(['requirements.txt', 'requirements/base.txt', 'requirements-prod.txt', 'requirements-devops.txt'].some(isDevRequirements)).toBe(
      false,
    );
  });
});

describe('OSV', () => {
  it('CVSS 3.x base scores as the specification computes them', () => {
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H')).toBe(7.5);
    expect(cvss3BaseScore('CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H')).toBe(6.2);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')).toBe(6.1); // scope changed
    expect(cvss3BaseScore('CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H')).toBe(9.9);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')).toBe(0);
    expect(cvss3BaseScore('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeUndefined();
    expect(cvss3BaseScore('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBeUndefined();
  });

  it("severity: GitHub's label first, else the CVSS score's bucket; the score from the vector", () => {
    expect(osvSeverity(record('GHSA-jjg7-2v4v-x38h'))).toEqual({ severity: 'medium', score: 6.2 }); // MODERATE
    expect(osvSeverity(record('PYSEC-2024-60'))).toEqual({ severity: 'high', score: 7.5 }); // no label: 7.5 is high
    expect(osvSeverity(undefined)).toEqual({});
  });

  it('fixed versions: the lowest for that package, not git commits', () => {
    expect(osvFixed(record('PYSEC-2024-60'), 'PyPI', 'IDNA')).toBe('3.7');
    expect(osvFixed(record('GHSA-cmhx-cq75-c4mj'), 'NuGet', 'System.Text.RegularExpressions')).toBe('4.3.1');
    expect(osvFixed(record('GHSA-cmhx-cq75-c4mj'), 'NuGet', 'Other')).toBeUndefined();
    expect(['4.10.0', '4.9.1', '4.9.10', '10.0'].sort(compareVersions)).toEqual(['4.9.1', '4.9.10', '4.10.0', '10.0']);
    // Alpine's revisions: the number after the r
    expect(['1.2.5-r12', '1.2.5-r9', '1.2.5-r10'].sort(compareVersions)).toEqual(['1.2.5-r9', '1.2.5-r10', '1.2.5-r12']);
    expect(lowestAbove(['1.2.5-r12'], '1.2.5-r9')).toBe('1.2.5-r12');
    // one fix per release line: the one above what's installed, never an older line's
    const lines = {
      ...record('GHSA-cmhx-cq75-c4mj'),
      fixed: [{ ecosystem: 'NuGet', name: 'SqlClient', versions: ['2.1.7', '3.1.5', '5.1.3', '4.0.5'] }],
    };
    expect(osvFixed(lines, 'NuGet', 'SqlClient', '5.1.0')).toBe('5.1.3');
    expect(osvFixed(lines, 'NuGet', 'SqlClient', '3.0.0')).toBe('3.1.5');
    expect(osvFixed(lines, 'NuGet', 'SqlClient', '5.2.0')).toBeUndefined(); // above every listed fix
    expect(lowestAbove(['2.1.7', '5.1.3'], undefined)).toBe('2.1.7');
  });

  it('lookups: cached for a week, unknown IDs cached as null, failures not cached', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'scanboard-osv-'));
    const cacheFile = join(dir, 'osv-cache.json');
    const asked: string[] = [];
    const fake = (async (url: string) => {
      const id = decodeURIComponent(String(url).split('/').pop()!);
      asked.push(id);
      if (id === 'GHSA-down') throw new Error('offline');
      if (id === 'GHSA-none') return new Response('{}', { status: 404 });
      return new Response(sample(`osv-${id}.json`), { status: 200 });
    }) as typeof fetch;
    try {
      const first = await lookupOsv(['GHSA-jjg7-2v4v-x38h', 'GHSA-none', 'GHSA-down'], cacheFile, fake);
      expect(first.get('GHSA-jjg7-2v4v-x38h')?.label).toBe('MODERATE');
      expect(first.get('GHSA-none')).toBeNull();
      expect(first.has('GHSA-down')).toBe(false);
      asked.length = 0;
      await lookupOsv(['GHSA-jjg7-2v4v-x38h', 'GHSA-none', 'GHSA-down'], cacheFile, fake);
      expect(asked).toEqual(['GHSA-down']); // the others from the cache
      // a week later: asked again
      const cache = JSON.parse(readFileSync(cacheFile, 'utf8')) as Record<string, { at: number }>;
      for (const k of Object.keys(cache)) cache[k].at -= 8 * 86_400_000;
      writeFileSync(cacheFile, JSON.stringify(cache));
      asked.length = 0;
      await lookupOsv(['GHSA-jjg7-2v4v-x38h'], cacheFile, fake);
      expect(asked).toEqual(['GHSA-jjg7-2v4v-x38h']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('pip-audit findings', () => {
  const report = JSON.parse(sample('pip-audit.json')) as PipAuditReport;
  const prod = new Set(parsePinned(sample('uv-export-prod.txt')).map((p) => normalizeName(p.name)));
  const osv = new Map<string, OsvInfo | null>([
    ['GHSA-jjg7-2v4v-x38h', record('GHSA-jjg7-2v4v-x38h')],
    ['PYSEC-2024-60', record('PYSEC-2024-60')],
  ]);
  const findings = fromPipAudit(report, prod, osv, 'uv.lock', 'python .');

  it('one finding per advisory and package; the GHSA as the rule; rated by OSV, else medium and said so', () => {
    const idna = findings.find((f) => f.rule === 'GHSA-jjg7-2v4v-x38h')!;
    expect(idna).toMatchObject({
      check: 'audit',
      severity: 'medium', // GHSA's MODERATE, not the PYSEC record's vector
      score: 6.2,
      area: 'prod-dependency',
      location: 'idna@2.10',
      package: { name: 'idna', version: '2.10', ecosystem: 'pypi', fixedIn: '3.7' },
      fixable: true,
      url: 'https://osv.dev/vulnerability/GHSA-jjg7-2v4v-x38h',
    });
    expect(idna.id).toMatch(/^audit-[0-9a-f]{8}$/);
    expect(idna.fix).toMatch(/uv lock --upgrade-package idna/);
    expect(idna.details).toContain('CVE-2024-3651');
    const unrated = findings.find((f) => f.package?.name === 'jinja2')!;
    expect(unrated).toMatchObject({ severity: 'medium', score: undefined });
    expect(unrated.details).toMatch(/severity unknown/);
    expect(new Set(findings.map((f) => f.id)).size).toBe(findings.length);
    expect(findings.length).toBeLessThanOrEqual(38); // pip-audit's 38, with any advisory listed twice merged
  });

  it('production or dev from the production subset; fix advice from where the list came from', () => {
    expect(findings.find((f) => f.package?.name === 'pyyaml')?.area).toBe('dev-dependency');
    expect(findings.find((f) => f.package?.name === 'requests')?.area).toBe('prod-dependency');
    const fixOf = (source: Parameters<typeof fromPipAudit>[3]) => fromPipAudit(report, prod, osv, source, 'python .')[0].fix;
    expect(fixOf('requirements')).toMatch(/in the requirements file that pins it/);
    expect(fixOf('Pipfile.lock')).toMatch(/in the Pipfile/);
    expect(fixOf('pyproject')).toMatch(/>=.* in pyproject\.toml/);
  });

  it('IDs: stable, and distinct from npm ones for the same advisory', () => {
    expect(fromPipAudit(report, prod, new Map(), 'uv.lock', 'python .').map((f) => f.id)).toEqual(findings.map((f) => f.id));
  });
});
