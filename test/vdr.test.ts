/**
 * The CycloneDX VDR that `scanboard assessment` writes with the report (src/vdr.mts): the vulnerable components, one
 * vulnerability per finding, and what was done about each.
 */
import { describe, expect, it } from 'vitest';
import type { Entry, FindingsFile } from '../src/assessment.mjs';
import { vdrOf, type VdrContext } from '../src/vdr.mjs';

const pkg = (o: Partial<Entry> & Pick<Entry, 'id' | 'rule'>): Entry => ({
  check: 'audit',
  severity: 'high',
  area: 'prod-dependency',
  title: `${o.rule} in qs`,
  location: 'qs@6.7.0',
  package: { name: 'qs', version: '6.7.0', ecosystem: 'npm', fixedIn: '6.10.3' },
  fix: 'Upgrade qs to 6.10.3.',
  fixable: true,
  ...o,
});
const data = (o: Partial<FindingsFile>): FindingsFile => ({
  generatedAt: '2026-12-10T10:00:00.000Z',
  commit: 'abcdef1',
  branch: 'main',
  checks: [{ check: 'audit', status: 'findings', tool: 'npm 10.9.0' }],
  open: [],
  ...o,
});
const ctx: VdrContext = {
  project: 'shop',
  version: '9.9.9',
  generatedAt: Date.parse('2026-12-12T09:00:00Z'),
  serialNumber: 'urn:uuid:00000000-0000-4000-8000-000000000000',
};

describe('the VDR', () => {
  it('a CycloneDX 1.6 document: the application, scanboard as its tool, the commit it describes', () => {
    const v = vdrOf(data({ dirty: true }), ctx);
    expect(v).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: ctx.serialNumber, version: 1 });
    expect(v.metadata.timestamp).toBe('2026-12-12T09:00:00.000Z');
    expect(v.metadata.tools.components).toEqual([{ type: 'application', name: 'scanboard', version: '9.9.9' }]);
    expect(v.metadata.component).toEqual({
      type: 'application',
      'bom-ref': 'shop',
      name: 'shop',
      properties: [
        { name: 'scanboard:branch', value: 'main' },
        { name: 'scanboard:commit', value: 'abcdef1' },
        { name: 'scanboard:uncommitted-changes', value: 'true' },
        { name: 'scanboard:results', value: '2026-12-10T10:00:00.000Z' },
      ],
    });
    expect(v.components).toEqual([]);
    expect(v.vulnerabilities).toEqual([]);
  });

  it('a finding: its advisory, rating, CWEs, fix and the component it affects; open is in triage, to update', () => {
    const v = vdrOf(
      data({
        open: [
          pkg({
            id: 'audit-1',
            rule: 'GHSA-aaaa-bbbb-cccc',
            score: 7.5,
            cwe: ['CWE-1321'],
            url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc',
            new: true,
          }),
        ],
      }),
      ctx,
    );
    expect(v.components).toEqual([
      { type: 'library', 'bom-ref': 'pkg:npm/qs@6.7.0', name: 'qs', version: '6.7.0', purl: 'pkg:npm/qs@6.7.0' },
    ]);
    expect(v.vulnerabilities).toEqual([
      {
        'bom-ref': 'audit-1',
        id: 'GHSA-aaaa-bbbb-cccc',
        source: { name: 'GitHub Advisory Database', url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc' },
        ratings: [{ source: { name: 'npm 10.9.0' }, score: 7.5, severity: 'high' }],
        cwes: [1321],
        description: 'GHSA-aaaa-bbbb-cccc in qs',
        recommendation: 'Upgrade qs to 6.10.3.',
        advisories: [{ url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc' }],
        analysis: { state: 'in_triage', response: ['update'] },
        affects: [{ ref: 'pkg:npm/qs@6.7.0', versions: [{ version: '6.7.0', status: 'affected' }] }],
        properties: [
          { name: 'scanboard:id', value: 'audit-1' },
          { name: 'scanboard:check', value: 'audit' },
          { name: 'scanboard:area', value: 'prod-dependency' },
          { name: 'scanboard:fixed-in', value: '6.10.3' },
          { name: 'scanboard:owasp', value: 'A03:2025' },
          { name: 'scanboard:new', value: 'true' },
        ],
      },
    ]);
  });

  it("an accepted risk: won't fix, the suppression's reason; no fix yet: no response", () => {
    const { vulnerabilities } = vdrOf(
      data({
        open: [
          pkg({
            id: 'audit-2',
            rule: 'CVE-2026-0002',
            severity: 'note',
            fixable: false,
            package: { name: 'qs', version: '6.7.0', ecosystem: 'npm' },
          }),
        ],
        suppressed: [
          {
            ...pkg({ id: 'audit-3', rule: 'GHSA-dddd-eeee-ffff' }),
            suppression: { id: 'audit-3', reason: 'not reachable: server-side only', expires: '2027-03-01' },
          },
        ],
      }),
      ctx,
    );
    expect(vulnerabilities.map((x) => [x.id, x.ratings[0].severity, x.source?.name, x.analysis])).toEqual([
      ['CVE-2026-0002', 'info', 'NVD', { state: 'in_triage' }],
      [
        'GHSA-dddd-eeee-ffff',
        'high',
        'GitHub Advisory Database',
        { response: ['will_not_fix'], detail: 'Accepted: not reachable: server-side only (until 2027-03-01)' },
      ],
    ]);
  });

  it('an escalated finding: its action, owner and date in the analysis, open or accepted', () => {
    const escalation = { id: 'audit-2', action: 'plan the upgrade to qs 7', owner: 'web team', since: '2026-12-09' };
    const { vulnerabilities } = vdrOf(
      data({
        open: [pkg({ id: 'audit-2', rule: 'CVE-2026-0002', escalation })],
        suppressed: [
          {
            ...pkg({ id: 'audit-3', rule: 'GHSA-dddd-eeee-ffff', escalation: { ...escalation, id: 'audit-3', owner: undefined } }),
            suppression: { id: 'audit-3', reason: 'no fixed version yet: accepted for now', expires: '2027-03-01' },
          },
        ],
      }),
      ctx,
    );
    expect(vulnerabilities.map((x) => x.analysis)).toEqual([
      { state: 'in_triage', response: ['update'], detail: 'Escalated: on 2026-12-09, waiting for web team: plan the upgrade to qs 7' },
      {
        response: ['will_not_fix'],
        detail:
          'Accepted: no fixed version yet: accepted for now (until 2027-03-01). Escalated: on 2026-12-09, waiting for a person: plan the upgrade to qs 7',
      },
    ]);
  });

  it("each component once, each version it's installed at; the tool's package URL when it gave one; code findings aren't components", () => {
    const v = vdrOf(
      data({
        open: [
          pkg({ id: 'audit-1', rule: 'GHSA-1', package: { name: '@scope/x', version: '1.2.3, 1.4.0', ecosystem: 'npm' } }),
          pkg({ id: 'audit-2', rule: 'GHSA-2', package: { name: '@scope/x', version: '1.2.3', ecosystem: 'npm' } }),
          pkg({ id: 'audit-3', rule: 'PYSEC-2026-1', package: { name: 'Django', version: '4.2.0', ecosystem: 'pypi' } }),
          pkg({
            id: 'image-1',
            check: 'image',
            area: 'image',
            rule: 'CVE-2026-1',
            package: { name: 'musl', version: '1.2.6', ecosystem: 'apk', purl: 'pkg:apk/alpine/musl@1.2.6?os_name=alpine' },
          }),
          pkg({
            id: 'image-2',
            check: 'image',
            area: 'image',
            rule: 'CVE-2026-2',
            package: { name: 'zlib', version: '1.3', ecosystem: 'deb' },
          }),
          pkg({ id: 'codeql-1', check: 'codeql', area: 'app', rule: 'js/xss', package: undefined, file: 'src/a.ts', line: 1 }),
        ],
      }),
      ctx,
    );
    expect(v.components.map((c) => c.purl)).toEqual([
      'pkg:apk/alpine/musl@1.2.6?os_name=alpine',
      'pkg:deb/zlib@1.3',
      'pkg:npm/%40scope/x@1.2.3',
      'pkg:npm/%40scope/x@1.4.0',
      'pkg:pypi/django@4.2.0',
    ]);
    expect(v.vulnerabilities.map((x) => [x.id, x.affects.map((a) => a.ref)])).toEqual([
      ['GHSA-1', ['pkg:npm/%40scope/x@1.2.3', 'pkg:npm/%40scope/x@1.4.0']],
      ['GHSA-2', ['pkg:npm/%40scope/x@1.2.3']],
      ['PYSEC-2026-1', ['pkg:pypi/django@4.2.0']],
      ['CVE-2026-1', ['pkg:apk/alpine/musl@1.2.6?os_name=alpine']],
      ['CVE-2026-2', ['pkg:deb/zlib@1.3']],
    ]);
    expect(v.vulnerabilities.find((x) => x.id === 'PYSEC-2026-1')?.source).toEqual({
      name: 'OSV',
      url: 'https://osv.dev/vulnerability/PYSEC-2026-1',
    });
  });
});
