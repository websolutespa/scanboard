/**
 * `scanboard assessment` (src/assessment-run.mts), run in a temporary repository: what it reads (findings.json), the
 * files it writes, what it prints and its exit code. The document itself is test/assessment.test.ts's.
 */
import { mkdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { runScript, tempRepo } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const assessment = (cwd: string, argv: string[] = []) =>
  runScript('assessment-run', { cwd, argv: ['assessment', ...argv], env: { SCANBOARD_DATA_DIR: undefined } });

const findings = {
  generatedAt: '2099-01-01T10:00:00.000Z',
  commit: 'abcdef1234567890',
  dirty: false,
  branch: 'main',
  checks: [
    {
      check: 'image',
      status: 'findings',
      target: 'image `shop:latest` built 01/01/2099',
      tool: 'Docker Scout 1.28.0, Trivy 0.76.2',
      ranAt: '2099-01-01T09:59:00.000Z',
      findings: 1,
    },
  ],
  open: [
    {
      id: 'image-12345678',
      check: 'image',
      severity: 'high',
      area: 'image',
      rule: 'CVE-2099-0001',
      title: 'CVE-2099-0001 in musl 1.2.6',
      location: 'shop:latest: apk/musl@1.2.6',
      package: { name: 'musl', version: '1.2.6', ecosystem: 'apk', fixedIn: '1.2.7' },
      fix: 'Rebuild on a newer base image.',
    },
  ],
  quality: [],
  suppressed: [],
  fixed: [],
};
const security = (repo: string, ...p: string[]) => join(repo, '.scanboard', 'security', ...p);

describe('scanboard assessment', () => {
  it('from findings.json: assessment.html and assessment.md next to it, the image from its check', async () => {
    const repo = tempRepo({ '.scanboard/security/findings.json': JSON.stringify(findings), 'package.json': '{}' });
    const r = await assessment(repo);
    expect(r.code, r.err).toBeUndefined(); // ended without process.exit: 0
    expect(r.out).toMatch(/Assessment of .+: 1 open finding\(s\)/);
    expect(r.out).toContain(security(repo, 'assessment.html'));
    const page = readFileSync(security(repo, 'assessment.html'), 'utf8');
    expect(page).toMatch(/<dt>Container image<\/dt>\s*<dd><code>shop:latest<\/code><\/dd>/);
    expect(page).toContain('<h4 id="F-01">F-01 CVE-2099-0001 in musl 1.2.6</h4>');
    expect(page).toMatch(/<dt>Projects<\/dt>\s*<dd>node <code>\.<\/code><\/dd>/);
    const md = readFileSync(security(repo, 'assessment.md'), 'utf8');
    expect(md).toContain('| [F-01](#f-01) | CVE-2099-0001 in musl 1.2.6 | **High** | A03 | container image | 1 |');
  });

  it('several images: each the check read, not the one it says was not built', async () => {
    const target =
      'image `web:1` built 01/01/2099; image `worker:1` built 01/01/2099; image `api:1` not built (scanboard --build builds it): not scanned';
    const several = { ...findings, checks: [{ ...findings.checks[0], target }] };
    const repo = tempRepo({ '.scanboard/security/findings.json': JSON.stringify(several), 'package.json': '{}' });
    const r = await assessment(repo);
    expect(r.code, r.err).toBeUndefined();
    const page = readFileSync(security(repo, 'assessment.html'), 'utf8');
    expect(page).toMatch(/<dt>Container images<\/dt>\s*<dd><code>web:1<\/code>, <code>worker:1<\/code><\/dd>/);
    expect(page).toContain('dependencies, container images and git history');
  });

  it('with them, assessment.cdx.json: the vulnerable components as a CycloneDX VDR, a new serial number each time', async () => {
    const repo = tempRepo({ '.scanboard/security/findings.json': JSON.stringify(findings), 'package.json': '{}' });
    const r = await assessment(repo);
    expect(r.code, r.err).toBeUndefined();
    expect(r.out).toContain(
      `VDR:      ${security(repo, 'assessment.cdx.json')}   (CycloneDX 1.6: 1 vulnerable component(s), 1 vulnerability)`,
    );
    const vdr = JSON.parse(readFileSync(security(repo, 'assessment.cdx.json'), 'utf8'));
    expect(vdr).toMatchObject({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      metadata: {
        component: {
          properties: [
            { name: 'scanboard:branch', value: 'main' },
            { name: 'scanboard:commit', value: 'abcdef1234567890' },
            { name: 'scanboard:results', value: findings.generatedAt },
          ],
        },
      },
    });
    expect(vdr.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/);
    expect(vdr.components).toEqual([
      { type: 'library', 'bom-ref': 'pkg:apk/musl@1.2.6', name: 'musl', version: '1.2.6', purl: 'pkg:apk/musl@1.2.6' },
    ]);
    expect(vdr.vulnerabilities[0]).toMatchObject({
      id: 'CVE-2099-0001',
      analysis: { state: 'in_triage' },
      affects: [{ ref: 'pkg:apk/musl@1.2.6' }],
    });
    expect(readFileSync(security(repo, 'assessment.html'), 'utf8')).toContain('<code>.scanboard/security/assessment.cdx.json</code>');
    const again = await assessment(repo);
    expect(again.code).toBeUndefined();
    expect(JSON.parse(readFileSync(security(repo, 'assessment.cdx.json'), 'utf8')).serialNumber).not.toBe(vdr.serialNumber);
  });

  it('scanboard.json edited after the results: suppressions not applied yet, said so', async () => {
    const repo = tempRepo({
      '.scanboard/security/findings.json': JSON.stringify({ ...findings, generatedAt: '2001-01-01T00:00:00.000Z' }),
      'scanboard.json': '{}',
    });
    utimesSync(join(repo, 'scanboard.json'), new Date(), new Date());
    const r = await assessment(repo);
    expect(r.code).toBeUndefined();
    expect(r.out).toMatch(/scanboard\.json changed after the results were gathered .*scanboard --report-only applies them/);
  });

  it('no results yet, or unreadable ones: exit 2, with what to do', async () => {
    const repo = tempRepo({ 'package.json': '{}' });
    let r = await assessment(repo);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/No results yet .*run scanboard first/);
    mkdirSync(security(repo), { recursive: true });
    writeFileSync(security(repo, 'findings.json'), '{ not json');
    r = await assessment(repo);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/can't be read: .*scanboard --report-only writes it again/);
    writeFileSync(security(repo, 'findings.json'), JSON.stringify({ generatedAt: 'x' }));
    r = await assessment(repo);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/is not scanboard's findings \(no checks list\)/);
  });

  it('--help; an unknown option is exit 2', async () => {
    const repo = tempRepo({ 'package.json': '{}' });
    expect((await assessment(repo, ['--help'])).out).toMatch(/^Usage: scanboard assessment \[--open\]/);
    const r = await assessment(repo, ['--nope']);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/Unknown option '--nope'[\s\S]*Usage:/);
  });
});
