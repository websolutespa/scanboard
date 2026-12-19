/**
 * The assessment document (src/assessment.mts): findings grouped into vulnerabilities, the overall risk, and the
 * document built from a findings.json, as HTML and Markdown.
 */
import { describe, expect, it } from 'vitest';
import {
  buildAssessment,
  checkFindingsFile,
  issuesOf,
  postureOf,
  recommendations,
  renderAssessmentHtml,
  renderAssessmentMarkdown,
  sonarRatingsNote,
  type AssessmentContext,
  type CheckEntry,
  type Entry,
  type FindingsFile,
} from '../src/assessment.mjs';
import { CHECK_NAMES } from '../src/findings.mjs';
import { BRAND_HTML } from '../src/icon.mjs';

const f = (o: Partial<Entry> & Pick<Entry, 'id'>): Entry => ({
  check: 'codeql',
  severity: 'high',
  area: 'app',
  rule: 'js/xss',
  title: 'Reflected cross-site scripting',
  location: 'src/a.ts:1',
  file: 'src/a.ts',
  line: 1,
  fix: 'Escape the value.',
  ...o,
});
const pkg = (id: string, rule: string, severity: Entry['severity'], fixedIn: string | undefined, o: Partial<Entry> = {}) =>
  f({
    id,
    check: 'audit',
    severity,
    area: 'prod-dependency',
    rule,
    title: `${rule} in qs`,
    location: 'qs@6.7.0',
    file: undefined,
    line: undefined,
    package: { name: 'qs', version: '6.7.0', ecosystem: 'npm', fixedIn },
    fix: `Upgrade qs to ${fixedIn}.`,
    fixable: !!fixedIn,
    url: `https://github.com/advisories/${rule}`,
    ...o,
  });

const checks: CheckEntry[] = [
  {
    check: 'audit',
    status: 'findings',
    target: 'dependencies in package-lock.json',
    tool: 'npm 10.9.0',
    ranAt: '2026-12-10T10:00:00Z',
    findings: 2,
    report: '.scanboard/security/audit.json',
  },
  { check: 'codeql', status: 'findings', target: 'the sources', tool: 'CodeQL 2.27.6', ranAt: '2026-12-10T10:05:00Z', findings: 3 },
  { check: 'semgrep', status: 'error', reason: 'Docker is not running', target: 'the sources' },
];
const ctx: AssessmentContext = {
  project: 'shop',
  version: '9.9.9',
  generatedAt: Date.parse('2026-12-12T09:00:00Z'),
  projects: [{ type: 'node', path: '.' }],
  outDir: '.scanboard/security',
};

describe('the vulnerabilities', () => {
  const open = [
    f({ id: 'codeql-1', cwe: ['CWE-79'] }),
    f({ id: 'codeql-2', location: 'src/b.ts:9', file: 'src/b.ts', new: true }),
    pkg('audit-1', 'GHSA-aaaa-bbbb-cccc', 'medium', '6.10.3'),
    pkg('audit-2', 'GHSA-dddd-eeee-ffff', 'critical', '6.14.1', { score: 9.1 }),
    f({ id: 'codeql-3', rule: 'js/log-injection', title: 'Log injection', severity: 'medium', area: 'tests', cwe: ['CWE-117'] }),
  ];

  it("a component's advisories are one, a rule's places are one; most urgent first, numbered", () => {
    const issues = issuesOf(open);
    expect(issues.map((x) => [x.ref, x.title, x.risk, x.findings.length])).toEqual([
      ['F-01', 'qs 6.7.0: 2 known vulnerabilities', 'critical', 2],
      ['F-02', 'Reflected cross-site scripting', 'high', 2],
      ['F-03', 'Log injection', 'medium', 1],
    ]);
    const [qs, xss, log] = issues;
    // the version that fixes the most demanding advisory fixes them all
    expect(qs).toMatchObject({ kind: 'component', score: 9.1, category: 'A03:2025' });
    expect(qs.remediation).toBe('Upgrade qs to 6.14.1. Version 6.14.1 fixes all 2 known vulnerabilities.');
    expect(xss).toMatchObject({ kind: 'code', rule: 'js/xss', category: 'A05:2025', cwe: ['CWE-79'], files: 2, fresh: 1 });
    expect(log).toMatchObject({ category: 'A09:2025', areas: ['tests'] });
  });

  it('an advisory without a fixed version: said, not "fixes all"', () => {
    const [qs] = issuesOf([
      pkg('audit-1', 'GHSA-aaaa-bbbb-cccc', 'high', '6.10.3'),
      pkg('audit-2', 'GHSA-dddd-eeee-ffff', 'high', undefined),
    ]);
    expect(qs.remediation).toBe('Upgrade qs to 6.10.3. Some advisories have no fixed version yet: see each one below.');
  });

  it('an advisory with copies in several ranges, a fix each: said, not "fixes all"', () => {
    const [qs] = issuesOf([
      pkg('audit-1', 'GHSA-aaaa-bbbb-cccc', 'high', '6.10.3'),
      pkg('audit-2', 'GHSA-dddd-eeee-ffff', 'high', '5.2.1, 6.10.4'),
    ]);
    expect(qs.remediation).toBe('Upgrade qs to 6.10.3. Some advisories need a fix per installed version: see each one below.');
  });

  it("a leaked secret's group: the rotation, not the deletion of a copy never committed", () => {
    const leak = (id: string, rotate: boolean, fix: string) =>
      f({ id, check: 'secrets', rule: 'own-secret-api-key', severity: 'critical', title: 'Own secret outside its env file', rotate, fix });
    const [x] = issuesOf([leak('secrets-1', false, 'Delete this copy.'), leak('secrets-2', true, 'Rotate it.')]);
    expect(x).toMatchObject({ remediation: 'Rotate it.', category: 'A07:2025' });
  });

  it("a rebuild on today's base image: a key recommendation ranked as what it clears; what it clears entirely isn't listed again", () => {
    const os = (id: string, name: string, severity: Entry['severity']) =>
      f({
        id,
        check: 'image',
        severity,
        area: 'image',
        rule: `CVE-2026-${id.slice(-4)}`,
        title: `CVE in ${name}`,
        location: `${name}@1.0`,
        file: undefined,
        line: undefined,
        package: { name, version: '1.0', ecosystem: 'alpine', fixedIn: '1.1' },
        fix: `Upgrade ${name}.`,
      });
    const rebuild = f({
      id: 'image-deb4dbae',
      check: 'image',
      severity: 'note',
      area: 'image',
      rule: 'image/base-refresh',
      title: 'node:22-alpine has moved on: rebuilding clears 2 of 3 vulnerabilities in shop:latest',
      location: 'Dockerfile:1',
      file: 'Dockerfile',
      line: 1,
      fix: "Rebuild on today's node:22-alpine (scanboard --build, which pulls it), then re-scan: no change to the Dockerfile.",
      details: "today's node:22-alpine: alpine 3.23.2 · clears image-0000aaaa, image-0000bbbb",
    });
    const open = [
      os('image-0000aaaa', 'busybox', 'high'),
      os('image-0000bbbb', 'busybox', 'high'),
      os('image-0000cccc', 'musl', 'critical'),
      f({ id: 'codeql-1', severity: 'high' }),
      f({ id: 'codeql-9', rule: 'js/other', title: 'Another note', severity: 'note' }),
      rebuild,
    ];
    const issues = issuesOf(open);
    const top = recommendations(issues);
    // busybox (both cleared) isn't listed again; the rebuild ranks high, before the high it doesn't clear
    expect(top.map(({ issue, risk }) => [issue.title, risk])).toEqual([
      ['CVE in musl', 'critical'],
      [rebuild.title, 'high'],
      ['Reflected cross-site scripting', 'high'],
    ]);
    // a rebuild that clears nothing still open isn't one
    expect(recommendations(issuesOf([rebuild, f({ id: 'codeql-1' })])).map((x) => x.issue.rule)).toEqual(['js/xss']);
    const page = renderAssessmentHtml(
      buildAssessment({ generatedAt: '2026-12-10T10:06:00Z', checks, open, suppressed: [], fixed: [] }, ctx),
    );
    expect(page).toMatch(/<li><strong>F-\d+ \(clears high\)<\/strong> node:22-alpine has moved on: rebuilding clears 2 of 3/);
  });

  it('the overall risk: the worst exposed; development tooling only is low at most; none without findings', () => {
    expect(postureOf(open, checks)).toMatchObject({ risk: 'critical', exposed: 4, internal: 1 });
    expect(postureOf(open, checks).incomplete.map((c) => c.check)).toEqual(['semgrep']);
    const dev = [pkg('audit-1', 'GHSA-aaaa-bbbb-cccc', 'critical', '1.0.0', { area: 'dev-dependency' })];
    expect(postureOf(dev, []).risk).toBe('low');
    expect(postureOf([f({ id: 'x', area: 'tests', severity: 'note' })], []).risk).toBe('note');
    expect(postureOf([], []).risk).toBeUndefined();
  });
});

describe("SonarQube's ratings beside the overall risk", () => {
  const sonar = (id: string, severity: Entry['severity']) => f({ id, check: 'sonarqube', severity });
  const why =
    /^The ratings are SonarQube's, from its own analysis of the code: .* \(section 2\): the highest risk of every check's open findings in what runs in production\.$/;

  it('the accepted findings give the security rating: said, with how many', () => {
    const note = sonarRatingsNote(
      'D',
      [sonar('s-1', 'low')],
      [sonar('s-2', 'high'), sonar('s-3', 'high'), sonar('s-4', 'medium'), f({ id: 'c-1' })],
    );
    expect(note).toMatch(
      /in what runs in production\. Here the security rating D comes from 2 findings of high security impact accepted in scanboard\.json, which SonarQube still counts as open\.$/,
    );
  });

  it('otherwise the reason only: the open findings give it too, or the accepted ones another letter, or none accepted', () => {
    expect(sonarRatingsNote('D', [sonar('s-1', 'high')], [sonar('s-2', 'high')])).toMatch(why);
    expect(sonarRatingsNote('C', [], [sonar('s-2', 'high')])).toMatch(why);
    expect(sonarRatingsNote('D', [], [f({ id: 'c-1', severity: 'high' })])).toMatch(why);
    expect(sonarRatingsNote('A', [], [])).toMatch(why);
  });

  it('in the code quality section, under the measures, when SonarQube measured them', () => {
    const measured = {
      check: 'sonarqube',
      status: 'findings',
      quality: { measures: { ratings: { security: 'D' } } },
    } as unknown as CheckEntry;
    const data = {
      generatedAt: '2026-12-10T10:06:00Z',
      checks: [...checks.filter((c) => c.check !== 'sonarqube'), measured],
      open: [],
      suppressed: [{ ...sonar('s-2', 'high'), suppression: { id: 's-2', reason: 'accepted' } }],
    } as unknown as FindingsFile;
    const md = renderAssessmentMarkdown(buildAssessment(data, ctx));
    expect(md).toMatch(
      /Ratings go from A \(best\) to E[^\n]*_\n\n_The ratings are SonarQube's[^\n]*the security rating D comes from 1 finding of high security impact/,
    );
  });
});

describe('the document', () => {
  const data: FindingsFile = {
    generatedAt: '2026-12-10T10:06:00Z',
    commit: '0123456789abcdef',
    dirty: true,
    branch: 'main',
    checks,
    open: [
      f({
        id: 'codeql-1',
        cwe: ['CWE-79'],
        title: 'XSS <script>alert(1)</script>',
        url: 'javascript:alert(1)',
        details: 'Taints `a | b`.',
      }),
      pkg('audit-1', 'GHSA-aaaa-bbbb-cccc', 'medium', '6.10.3', { new: true }),
      f({ id: 'semgrep-1', check: 'semgrep', rule: 'x.custom', title: 'Custom rule', severity: 'low' }),
    ],
    quality: [f({ id: 'sonarqube-1', check: 'sonarqube', quality: true, severity: 'medium' })],
    suppressed: [
      {
        ...f({ id: 'codeql-9', title: 'Accepted one' }),
        suppression: { id: 'codeql-9', reason: 'Only reachable by admins.', expires: '2027-01-31' },
      },
    ],
    fixed: [
      {
        id: 'audit-7',
        check: 'audit',
        severity: 'high',
        area: 'prod-dependency',
        title: 'Old advisory',
        location: 'x@1',
        since: { ranAt: '2026-12-01T10:00:00Z' },
      },
    ],
  };
  const a = buildAssessment(data, ctx);
  const page = renderAssessmentHtml(a);
  const md = renderAssessmentMarkdown(a);

  it("WSTG's sections, in order, with a table of contents", () => {
    const headings = [...page.matchAll(/<h[123] id="[^"]+">([^<]+)<\/h[123]>/g)].map((m) => m[1]);
    expect(headings).toEqual([
      'Vulnerability Assessment Report',
      '1. Introduction',
      '1.1 Document control',
      '1.2 Contents',
      '1.3 Prepared by',
      '1.4 Scope',
      '1.5 Limitations',
      '1.6 Timeline',
      '1.7 Disclaimer',
      '2. Executive summary',
      '3. Findings',
      '3.1 Summary',
      '3.2 Details',
      '3.3 Waiting for a person',
      '3.4 Accepted risks',
      '3.5 Resolved since the previous scan',
      '4. Code quality',
      'A. Appendix: methodology',
      'B. Appendix: risk rating',
      'C. Appendix: OWASP Top 10:2025',
      'D. Appendix: files',
    ]);
    expect(page).toContain('<a href="#s-2">2. Executive summary</a>');
    expect(page).toContain('<h2 id="s-2">');
  });

  it('the executive summary: the overall risk, the counts, what changed, the recommendations', () => {
    expect(page).toMatch(/<strong>Overall risk: <\/strong><span class="risk risk-high">High<\/span>/);
    expect(page).toContain('1 check did not complete: the results are partial.');
    expect(page).toContain('Since the previous scan: 1 new, 1 resolved.');
    expect(page).toContain('1 finding is accepted as risks');
    expect(page).toMatch(
      /<ol>\s*<li><strong>F-01 \(High\)<\/strong> XSS &lt;script&gt;alert\(1\)&lt;\/script&gt;\. Escape the value\.<\/li>/,
    );
  });

  it("a check that didn't complete is a limitation; scope and methodology name each check's tool", () => {
    expect(page).toContain(`<strong>${CHECK_NAMES.semgrep.label}: failed</strong> (Docker is not running)`);
    expect(page).toContain(`<td>${CHECK_NAMES.codeql.label}</td><td>CodeQL 2.27.6</td>`);
    expect(page).toContain('commit <code>0123456789ab</code>'.replace('commit ', '')); // the short commit
  });

  it('the details: risk, category, weakness, where, remediation, each finding with its scanboard ID', () => {
    expect(page).toContain('<h4 id="F-01">F-01 XSS &lt;script&gt;alert(1)&lt;/script&gt;</h4>');
    expect(page).toContain('<a href="https://top10.owasp.org/2025/A05_2025-Injection/">A05:2025 Injection</a>');
    expect(page).toContain('<a href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a>');
    expect(page).toContain('<td><code>codeql-1</code></td>');
    expect(page).toContain('<td><code>qs@6.7.0</code>'.replace('<td>', '')); // a component's place
    // a rule's link that isn't http(s) is left out, its text kept
    expect(page).not.toContain('javascript:');
    expect(page).toContain('rule <code>js/xss</code>');
  });

  it('accepted risks with their reason, the resolved, the OWASP coverage, the files', () => {
    expect(page).toContain('<td>Only reachable by admins.</td><td>2027-01-31</td>');
    expect(page).toContain('<td><code>audit-7</code></td><td>Old advisory</td>');
    expect(page).toMatch(/A03:2025 Software Supply Chain Failures<\/a><\/td><td><a href="#F-02">F-02<\/a><\/td><td class="num">1<\/td>/);
    expect(page).toContain('Not mapped (no CWE, or none in the list)');
    expect(page).toContain('<code>.scanboard/security/audit.json</code>: the tool');
  });

  it('what waits for a person: a section with the action, owner and date, a tag on the finding; none: said so', () => {
    const escalation = {
      id: 'semgrep-1',
      action: 'decide whether the custom rule matches user input',
      owner: 'web team',
      since: '2026-12-09',
    };
    const open = data.open.map((x) => (x.id === 'semgrep-1' ? { ...x, escalation } : x));
    const escalated = renderAssessmentMarkdown(buildAssessment({ ...data, open }, ctx));
    expect(escalated).toContain('1 finding waits for a person’s action or decision (section 3.3).');
    expect(escalated).toContain('accepted as risks, each with a documented reason (section 3.4).');
    expect(escalated).toMatch(
      /\| `semgrep-1` \| Custom rule \| \*\*Low\*\* \| decide whether the custom rule matches user input \| web team \| 2026-12-09 \|/,
    );
    expect(escalated).toContain('Custom rule _escalated_');
    expect(md).toMatch(/3\.3 Waiting for a person[^]*?None\./);
    expect(md).not.toContain('_escalated_');
  });

  it("scanboard's mark atop the cover, in the page only (GitHub drops a data: image from Markdown)", () => {
    expect(page).toContain(`<main>\n${BRAND_HTML}\n<h1 id="cover">Vulnerability Assessment Report</h1>`);
    expect(md).not.toContain('scanboard</span>');
  });

  it('one self-contained page: no script, its own style only', () => {
    expect(page).not.toMatch(/<script/i);
    expect(page).toMatch(/content="default-src &#39;none&#39;; style-src &#39;sha256-[\w+/=]+&#39;; img-src data:/);
    expect(page).not.toContain('<script>alert(1)</script>');
  });

  it('the same in Markdown: tables escaped, anchors for the links', () => {
    expect(md.startsWith('<a id="cover"></a>\n\n# Vulnerability Assessment Report')).toBe(true);
    expect(md).toContain('| [F-01](#f-01) | XSS &lt;script&gt;alert(1)&lt;/script&gt; | **High** | A05 |');
    expect(md).toContain('**Description.** Taints \\`a \\| b\\`.');
    expect(md).toContain('- [2. Executive summary](#s-2)');
  });

  it("code in Markdown: its pipes escaped in a table cell only, its backslashes as written (GFM drops only a pipe's)", () => {
    const blocks = [
      { p: { code: 'a|b' } },
      { table: { head: ['Command'], rows: [[{ code: 'a|b' }], [{ code: 'C:\\x\\|y' }], [{ strong: { code: 'c|d' } }]] } },
    ];
    expect(renderAssessmentMarkdown({ title: 't', blocks })).toBe(
      ['`a|b`', '', '| Command |', '| --- |', '| `a\\|b` |', '| `C:\\x\\\\|y` |', '| **`c\\|d`** |', ''].join('\n'),
    );
  });

  it('no code quality section when nothing measured it and there are no quality findings', () => {
    const plain = renderAssessmentHtml(buildAssessment({ ...data, quality: [] }, ctx));
    expect(plain).not.toContain('Code quality');
    expect(plain).toContain('A. Appendix: methodology');
  });

  it('nothing open: said so, no recommendations', () => {
    const clean = renderAssessmentHtml(buildAssessment({ ...data, open: [], checks: checks.slice(0, 2) }, ctx));
    expect(clean).toContain('<strong>None</strong>. The checks found no open security weakness.');
    expect(clean).toContain('No open security findings.');
    expect(clean).not.toContain('Key recommendations');
  });

  it("an older or broken findings.json isn't read as no findings", () => {
    expect(checkFindingsFile(data)).toBe(data);
    expect(checkFindingsFile([])).toBe('not a JSON object');
    expect(checkFindingsFile({ generatedAt: 'x', checks: [] })).toBe('no open list');
  });
});
