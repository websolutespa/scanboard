/**
 * report.html (src/report-html.mts): every value from a scanner is inert text, links are only web, VS Code or
 * relative ones, the CSP allows exactly the page's own style and script, and the page holds the same findings as
 * report.md.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { CheckResult, SecurityFinding, SuppressionCheck } from '../src/findings.mjs';
import { ICON_SVG } from '../src/icon.mjs';
import { editorHref, renderHtmlReport } from '../src/report-html.mjs';

const f = (o: Partial<SecurityFinding>): SecurityFinding => ({
  id: 'codeql-00000000',
  check: 'codeql',
  severity: 'medium',
  area: 'app',
  rule: 'r',
  title: 't',
  location: 'l',
  fix: 'f',
  ...o,
});
const none: SuppressionCheck = { open: [], suppressed: [], unused: [], expired: [], invalid: [] };
/** The page's own <style> or <script>: the last one, after everything rendered from findings. */
const ownBlock = (page: string, tag: 'style' | 'script') => {
  const start = page.lastIndexOf(`<${tag}>`);
  return { start, inner: page.slice(start + tag.length + 2, page.indexOf(`</${tag}>`, start)) };
};
const ctx = { generatedAt: 0, commit: 'aaa', dirty: false, rootFromReport: '../..', root: 'C:\\repo' };
const result = (findings: SecurityFinding[]): Partial<Record<'codeql', CheckResult>> => ({
  codeql: {
    check: 'codeql',
    status: findings.length ? 'findings' : 'clean',
    target: 'sources',
    ranAt: 0,
    commit: 'aaa',
    ms: 1000,
    findings,
  },
});

describe('report.html', () => {
  it('scanner text is escaped everywhere: no markup, no script, no javascript: link', () => {
    const evil = f({
      id: 'codeql-11111111',
      title: '<img src=x onerror=alert(1)>',
      rule: '"><script>alert(2)</script>',
      location: "src/a'b.ts:3",
      file: 'src/"><svg onload=alert(3)>.ts',
      line: 3,
      details: '</details><script>alert(4)</script>',
      fix: '<b>bold</b>',
      url: 'javascript:alert(5)',
      package: { name: '<i>pkg</i>', version: '1', ecosystem: 'npm', via: ['<u>a</u>'] },
    });
    const page = renderHtmlReport(result([evil]), { ...none, open: [evil] }, { ...ctx, branch: '<b>main</b>' });
    const markup = page.slice(0, ownBlock(page, 'script').start); // all but the page's own script, checked by its hash below
    expect(markup).not.toMatch(/<(img|svg|i|u|b)[\s>]/);
    expect(markup).not.toContain('<script');
    expect(markup).not.toContain('href="javascript:');
    expect(markup).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(markup).toContain('<code>javascript:alert(5)</code>'); // shown, not linked
  });

  it('the CSP allows exactly the inline style and script, by hash, and nothing from the network', () => {
    const page = renderHtmlReport(result([]), none, ctx);
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(page)![1].replace(/&#39;/g, "'");
    const sha = (s: string) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;
    expect(csp).toContain(`style-src ${sha(ownBlock(page, 'style').inner)};`);
    expect(csp).toContain(`script-src ${sha(ownBlock(page, 'script').inner)};`);
    expect(csp).toMatch(/^default-src 'none';/);
    // images: only data: ones (the favicon, inline), never from the network
    expect(csp).toContain(' img-src data:;');
    expect(page).not.toMatch(/(src|href)="https?:/); // no remote style, script or font
  });

  it("the favicon: scanboard's icon, inline", () => {
    const page = renderHtmlReport(result([]), none, ctx);
    const href = /<link rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml;base64,([^"]+)">/.exec(page)?.[1];
    expect(Buffer.from(href!, 'base64').toString()).toBe(ICON_SVG);
  });

  it('docs/icon.svg: the same icon as src/icon.mts', () => {
    expect(readFileSync(join(import.meta.dirname, '..', 'docs', 'icon.svg'), 'utf8')).toBe(ICON_SVG);
  });

  it('links: files open in VS Code at the line, advisories only over http(s), tool reports relative', () => {
    expect(editorHref('C:\\repo', 'src/a b#1.ts', 12)).toBe('vscode://file/C:/repo/src/a%20b%231.ts:12');
    expect(editorHref('/home/me/repo/', '/src/a.ts')).toBe('vscode://file/home/me/repo/src/a.ts');
    const x = f({ file: 'src/a.ts', line: 7, location: 'src/a.ts:7', url: 'https://example.com/advisory' });
    const results = result([x]);
    results.codeql!.report = '.scanboard/codeql/results.md';
    const page = renderHtmlReport(results, { ...none, open: [x] }, ctx);
    expect(page).toContain('href="vscode://file/C:/repo/src/a.ts:7"');
    expect(page).toContain('href="https://example.com/advisory" rel="noreferrer noopener"');
    expect(page).toContain('href="../../.scanboard/codeql/results.md"');
  });

  it('the same content as report.md: open and suppressed findings, rotate, running and stale checks, problems', () => {
    const open = [f({ id: 'secrets-22222222', check: 'secrets', severity: 'critical', rotate: true })];
    const suppressed = [{ finding: f({ id: 'codeql-33333333' }), suppression: { id: 'codeql-33333333', reason: 'Only our own config' } }];
    const results = result([...open, suppressed[0].finding]);
    results.codeql!.commit = 'old';
    const page = renderHtmlReport(
      results,
      { ...none, open, suppressed, expired: [{ id: 'audit-44444444', reason: 'x'.repeat(30), expires: '2020-01-01' }] },
      { ...ctx, running: { semgrep: new Date(2026, 10, 29, 13, 5, 0).getTime() } },
    );
    expect(page).toContain('<html lang="en" data-running="true">'); // reloads while running
    expect(page).toContain('Running: Semgrep.');
    expect(page).toContain('running since 13:05:00');
    expect(page).toContain('>stale</span>');
    expect(page).toContain('1 secret(s) to rotate');
    expect(page).toMatch(/id="secrets-22222222"\s+data-status="open"/);
    expect(page).toMatch(/id="codeql-33333333"\s+data-status="suppressed"/);
    expect(page).toContain('Only our own config');
    expect(page).toContain('expired on 2020-01-01');
    expect(page).not.toContain('data-suppress="secrets-22222222"'); // a secret to rotate can't be suppressed
    expect(renderHtmlReport(result([]), none, ctx)).not.toContain('data-running');
    expect(renderHtmlReport(result([]), none, { ...ctx, checks: ['codeql'] })).not.toContain('Docker Scout');
  });

  it('code quality: tiles and the findings board count security only; a section with the measures and a board of its own', () => {
    const sec = f({ id: 'semgrep-11111111', check: 'semgrep', severity: 'high' });
    const bug = f({ id: 'sonarqube-22222222', check: 'sonarqube', severity: 'high', title: '<b>sort</b>' });
    const smell = f({ id: 'sonarqube-33333333', check: 'sonarqube', severity: 'low' });
    const results: Partial<Record<'semgrep' | 'sonarqube', CheckResult>> = {
      semgrep: { check: 'semgrep', status: 'findings', target: 's', ranAt: 0, ms: 1, findings: [sec] },
      sonarqube: {
        check: 'sonarqube',
        status: 'findings',
        target: 'q',
        ranAt: 0,
        ms: 1,
        findings: [bug, smell],
        quality: {
          measures: { ncloc: 10, ratings: { maintainability: 'A', reliability: 'E' }, languages: { '<i>ts</i>': 10 } },
          mostComplex: [{ file: 'src/"><svg onload=alert(1)>.ts', value: 9 }],
          mostDuplicated: [],
          coverageReports: [{ path: 'coverage/<b>lcov</b>.info', problem: 'not found (run the tests with coverage first)' }],
        },
      },
    };
    const page = renderHtmlReport(
      results,
      {
        ...none,
        open: [sec, bug],
        suppressed: [{ finding: smell, suppression: { id: smell.id, reason: 'Kept on purpose, see the ADR.' } }],
      },
      ctx,
    );
    const markup = page.slice(0, ownBlock(page, 'script').start);
    expect(markup).not.toMatch(/<(svg|i|b)[\s>]/);
    expect(markup).toMatch(/<div class="tile sev-high"><span class="n">1<\/span>/); // the semgrep one, not SonarQube's
    const [security, quality] = markup.split('<h2>Code quality</h2>');
    expect(security).toContain('<h2>Security findings</h2>');
    expect(security).toMatch(/data-board="security"[\s\S]*id="semgrep-11111111"/);
    expect(security).not.toContain('sonarqube-22222222');
    expect(quality).toContain('<span class="rating rating-E">E</span>');
    expect(quality).toContain('&lt;i&gt;ts&lt;/i&gt; 10');
    expect(quality).toContain('Most complex files');
    expect(quality).toContain('<th scope="row">Coverage</th>');
    expect(quality).toContain('not imported (coverage/&lt;b&gt;lcov&lt;/b&gt;.info: not found (run the tests with coverage first))');
    expect(quality).not.toContain('Most duplicated files');
    expect(quality).toMatch(
      /data-board="quality"[\s\S]*id="sonarqube-22222222"\s+data-status="open"[\s\S]*id="sonarqube-33333333"\s+data-status="suppressed"/,
    );
    // no quality check run, no quality findings: no section, and the findings keep their plain heading
    const plain = renderHtmlReport(result([]), none, ctx);
    expect(plain).not.toContain('Code quality');
    expect(plain).toContain('<h2>Findings</h2>');
  });
});
