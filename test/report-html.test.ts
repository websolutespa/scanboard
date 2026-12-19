/**
 * report.html (src/report-html.mts): every value from a scanner is inert text, links are only web, VS Code or
 * relative ones, the CSP allows exactly the page's own style and script, and the page holds the same findings as
 * report.md.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CHECK_NAMES, type CheckResult, type SecurityFinding, type SuppressionCheck } from '../src/findings.mjs';
import { BRAND_HTML, ICON_DATA_URL, ICON_SVG } from '../src/icon.mjs';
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
    // all but the page's own script, checked by its hash below, and its own mark (one image, the icon)
    const page0 = page.slice(0, ownBlock(page, 'script').start);
    // and the theme's script in the head, its own too (its hash is in the CSP: the test below)
    expect(page0.split(BRAND_HTML)).toHaveLength(2);
    const markup = page0.replace(BRAND_HTML, '').replace(/<script>try \{ const t = localStorage[^<]*<\/script>\n<\/head>/, '');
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
    // two scripts of its own: the theme's in the head, before the page draws, and the page's at the end
    const head = /<script>(.*?)<\/script>\n<\/head>/s.exec(page)![1];
    expect(csp).toContain(`script-src ${sha(head)} ${sha(ownBlock(page, 'script').inner)};`);
    expect(page.match(/<script>/g)).toHaveLength(2);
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

  it("scanboard's mark atop the header: the icon, inline, and the name", () => {
    const page = renderHtmlReport(result([]), none, ctx);
    expect(page).toContain(`<header>\n      <div class="masthead">${BRAND_HTML}<div class="theme"`);
    expect(page).toMatch(/<\/div><\/div>\n      <h1>Security report<\/h1>/);
    expect(BRAND_HTML).toContain(`<img src="${ICON_DATA_URL}" alt=""`);
    expect(BRAND_HTML).toContain('<span>scanboard</span>');
  });

  it('the theme: Auto, Light or Dark beside the mark, applied by CSS; the saved one set in the head; light in print', () => {
    const page = renderHtmlReport(result([]), none, ctx);
    const radios = [...page.matchAll(/<input type="radio" name="theme" value="(\w+)"( checked)? \/>/g)];
    expect(radios.map((m) => m[1] + (m[2] ?? ''))).toEqual(['auto checked', 'light', 'dark']);
    const style = ownBlock(page, 'style').inner;
    expect(style).toContain(':root[data-theme="dark"], :root:has(.theme input[value="dark"]:checked) { color-scheme: dark;');
    expect(style).toContain(
      '@media screen and (prefers-color-scheme: dark) {\n  :root:not([data-theme="light"]):not(:has(.theme input[value="light"]:checked))',
    );
    expect(style).not.toMatch(/@media \(prefers-color-scheme/); // never in print
    expect(page).toMatch(/<script>try \{ const t = localStorage\.getItem\('scanboard-theme'\); if \(t === 'light' \|\| t === 'dark'\)/);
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

  it("each check's row copies the command that re-runs it alone, with the latest scanboard; not while it runs", () => {
    const page = renderHtmlReport(result([]), none, { ...ctx, checks: ['codeql', 'semgrep', 'audit'], running: { semgrep: 0 } });
    expect(page).toContain('data-copy="npx -y @websolutespa/scanboard@latest codeql"'); // run: under its date
    expect(page).toContain('data-copy="npx -y @websolutespa/scanboard@latest audit"'); // not run yet
    expect(page).not.toContain('@latest semgrep'); // running: "running since" instead
    // the copy handler is set up before the script stops on a page without findings
    const script = ownBlock(page, 'script').inner;
    expect(script.indexOf('.checks .rerun')).toBeGreaterThan(-1);
    expect(script.indexOf('.checks .rerun')).toBeLessThan(script.indexOf('if (!boards.length)'));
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
    expect(page).toContain(`Running: ${CHECK_NAMES.semgrep.label}.`);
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

  it('escalations: a tag on the card, its line, a banner, the Escalated section, and the problems', () => {
    const open = [f({ id: 'secrets-22222222', check: 'secrets', severity: 'critical', rotate: true, title: 'API key' })];
    const escalation = { id: 'secrets-22222222', action: 'rotate the <b>API</b> key', owner: 'ops', since: '2026-12-17' };
    const page = renderHtmlReport(
      result(open),
      {
        ...none,
        open,
        escalations: { byId: new Map([[escalation.id, escalation]]), unused: [{ ...escalation, id: 'secrets-0000beef' }], invalid: [] },
      },
      ctx,
    );
    expect(page).toContain('<span class="escalated" title="Waiting for a person: see Escalated">escalated</span>');
    expect(page).toContain('<dt>Escalated</dt>');
    expect(page).toContain('on 2026-12-17, waiting for ops: rotate the &lt;b&gt;API&lt;/b&gt; key');
    expect(page).toContain('<strong>1 escalated:</strong> waiting for a person');
    expect(page).toMatch(
      /<section id="escalated">[^]*?<code>secrets-22222222<\/code>[^]*?<td>ops<\/td>\s*<td>2026-12-17<\/td>\s*<td>rotate the &lt;b&gt;API&lt;\/b&gt; key<\/td>\s*<td>open<\/td>/,
    );
    expect(page).toContain('<h2>Problems in scanboard.json</h2>');
    expect(page).toContain('<code>secrets-0000beef</code> (escalation): matches no current finding');
    const plain = renderHtmlReport(result(open), { ...none, open }, ctx);
    expect(plain).not.toContain('id="escalated"');
    expect(plain).not.toContain('class="escalated"');
  });

  it('code quality: tiles and the findings board count security only; a section with the measures and a board of its own', () => {
    const sec = f({ id: 'semgrep-11111111', check: 'semgrep', severity: 'high' });
    const bug = f({ id: 'sonarqube-22222222', check: 'sonarqube', severity: 'high', title: '<b>sort</b>', quality: true });
    const smell = f({ id: 'sonarqube-33333333', check: 'sonarqube', severity: 'low', quality: true });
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

describe('report.html: findings grouped by rule', () => {
  const xss = (id: string, file: string, o: Partial<SecurityFinding> = {}) =>
    f({ id, rule: 'js/xss', title: 'XSS', file, location: `${file}:1`, severity: 'high', ...o });

  it("a check's rule with several findings is one group, in the place of its most urgent; a lone finding stays a card", () => {
    const open = [
      xss('codeql-00000001', 'src/a.ts'),
      f({ id: 'codeql-00000002', rule: 'js/other', severity: 'medium' }),
      xss('codeql-00000003', 'src/a.ts', { severity: 'low' }),
      xss('codeql-00000004', 'src/b.ts', { severity: 'low' }),
      // the same rule from another check: a group of its own (here, of one)
      f({ id: 'semgrep-00000005', check: 'semgrep', rule: 'js/xss', severity: 'low' }),
    ];
    const suppressed = [
      { finding: xss('codeql-00000006', 'src/c.ts'), suppression: { id: 'codeql-00000006', reason: 'Escaped by the template.' } },
    ];
    const page = renderHtmlReport(
      { ...result(open), semgrep: { check: 'semgrep', status: 'findings', target: 's', ranAt: 0, ms: 1, findings: [open[4]] } },
      { ...none, open, suppressed },
      ctx,
    );
    const markup = page.slice(0, ownBlock(page, 'script').start);
    expect(markup).toContain('<div class="board grouped" data-board="security">');
    expect(markup).toContain('<input type="checkbox" role="switch" checked /> Group by rule');
    const groups = [...markup.matchAll(/<details class="group" data-status="(\w+)" data-key="([^"]+)">/g)].map((m) => m[2]);
    expect(groups).toEqual(['open:codeql:js/xss']);
    // the group first (its most urgent finding is), its findings in it, then the others in order
    const order = [...markup.matchAll(/class="(group|finding)(?: as-group)?"\s+(?:data-status="\w+" data-key="[^"]+"|id="([\w-]+)")/g)].map(
      (m) => m[2] ?? m[1],
    );
    expect(order).toEqual([
      'group',
      'codeql-00000001',
      'codeql-00000003',
      'codeql-00000004',
      'codeql-00000002',
      'semgrep-00000005',
      'codeql-00000006',
    ]);
    const group = markup.slice(markup.indexOf('<details class="group"'), markup.indexOf('id="codeql-00000001"'));
    expect(group).toMatch(/<span class="times">×3<\/span\s*>/);
    expect(group).toContain(`${CHECK_NAMES.codeql.label} · <code>js/xss</code> · 3 findings in 2 files`);
    expect(group).toContain('data-copy="codeql-00000001\ncodeql-00000003\ncodeql-00000004">Copy the 3 IDs');
    expect(group).toContain('Copy 3 suppression entries');
    // printed, a member with the group's title is one line under it: marked so; a lone card or another title isn't
    expect(markup).toMatch(/class="finding as-group"\s+id="codeql-00000001"/);
    expect(markup).toMatch(/class="finding"\s+id="codeql-00000002"/);
    expect(markup).toMatch(/class="finding"\s+id="codeql-00000006"/);
    expect(ownBlock(page, 'style').inner).toContain('@media print');
    expect(ownBlock(page, 'script').inner).toContain("addEventListener('beforeprint'");
    expect(group).toContain('{\n  &quot;id&quot;: &quot;codeql-00000001&quot;,\n  &quot;reason&quot;: &quot;&quot;\n},\n{');
    // the page's script still parses
    expect(() => new Function(ownBlock(page, 'script').inner)).not.toThrow();
  });

  it('a group: a secret to rotate is never offered for suppression, packages are counted; no repeated rule: no toggle', () => {
    const leak = (id: string, rotate: boolean) => f({ id, check: 'secrets', rule: 'generic-api-key', file: `.env.${id}`, rotate });
    const page = renderHtmlReport(result([]), { ...none, open: [leak('secrets-1', true), leak('secrets-2', false)] }, ctx);
    expect(page).toContain('Copy 1 suppression entries');
    expect(page).toContain(' <span class="rotate">rotate</span>');
    const pkg = (id: string, name: string) =>
      f({ id, check: 'audit', rule: 'GHSA-x', package: { name, version: '1.0.0', ecosystem: 'npm' } });
    expect(renderHtmlReport(result([]), { ...none, open: [pkg('audit-1', 'a'), pkg('audit-2', 'b')] }, ctx)).toContain(
      '2 findings in 2 packages',
    );
    const flat = renderHtmlReport(result([]), { ...none, open: [f({ id: 'codeql-1', rule: 'a' }), f({ id: 'codeql-2', rule: 'b' })] }, ctx);
    const flatMarkup = flat.slice(0, ownBlock(flat, 'script').start);
    expect(flatMarkup).not.toContain('Group by rule');
    expect(flatMarkup).not.toContain('class="group"');
  });
});
