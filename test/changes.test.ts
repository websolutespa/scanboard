/**
 * Runs compared (src/changes.mts), and how the reports show it (findings.mts, report-html.mts): new and fixed since a
 * check's previous run, partial runs, the baseline and the exit code, SARIF (src/sarif.mts).
 */
import { describe, expect, it } from 'vitest';
import {
  compareRuns,
  countedForExit,
  knownFromResult,
  notCheckedForKev,
  saveBaseline,
  type Baseline,
  type ExitRule,
} from '../src/changes.mjs';
import {
  applySuppressions,
  newIds,
  renderReport,
  type CheckResult,
  type SecurityFinding,
  type SuppressionCheck,
} from '../src/findings.mjs';
import { renderHtmlReport } from '../src/report-html.mjs';
import { toSarif } from '../src/sarif.mjs';

const finding = (id: string, o: Partial<SecurityFinding> = {}): SecurityFinding => ({
  id,
  check: 'audit',
  severity: 'high',
  area: 'prod-dependency',
  rule: `GHSA-${id}`,
  title: `Problem ${id}`,
  location: `pkg-${id}@1.0.0`,
  fix: 'Upgrade it.',
  ...o,
});
const result = (findings: SecurityFinding[], o: Partial<CheckResult> = {}): CheckResult => ({
  check: 'audit',
  status: findings.length ? 'findings' : 'clean',
  target: 'dependencies in package-lock.json',
  ranAt: 2_000,
  commit: 'bbb',
  ms: 10,
  findings,
  ...o,
});
const earlier = result([finding('a'), finding('b')], { ranAt: 1_000, commit: 'aaa' });

describe('runs compared', () => {
  it('new and fixed since the previous run, which becomes the next reference', () => {
    const { changes, known } = compareRuns(knownFromResult(earlier), result([finding('b'), finding('c')]));
    expect(changes).toMatchObject({ since: { ranAt: 1_000, commit: 'aaa' }, new: ['c'], fixed: [{ id: 'a', title: 'Problem a' }] });
    expect(known?.findings.map((f) => f.id)).toEqual(['b', 'c']);
    expect(known).toMatchObject({ ranAt: 2_000, commit: 'bbb' });
  });

  it("a check's first run compares nothing", () => {
    const { changes, known } = compareRuns(undefined, result([finding('a')]));
    expect(changes).toBeUndefined();
    expect(known?.findings).toHaveLength(1);
  });

  it('a failed or skipped run changes nothing; only a complete result seeds the first comparison', () => {
    const known = knownFromResult(earlier);
    expect(compareRuns(known, result([], { status: 'error', reason: 'npm not found' }))).toEqual({ known });
    expect(knownFromResult(result([], { status: 'skipped', reason: 'Docker is not running' }))).toBeUndefined();
    expect(knownFromResult(result([finding('a')], { reason: 'python worker: uv not found' }))).toBeUndefined();
  });

  it("a partial run: new ones, but nothing called fixed; the missing project's findings stay known", () => {
    const partial = result([finding('c')], { reason: 'python worker: uv not found' });
    const { changes, known } = compareRuns(knownFromResult(earlier), partial);
    expect(changes).toMatchObject({ new: ['c'], fixed: undefined });
    expect(known?.findings.map((f) => f.id).sort()).toEqual(['a', 'b', 'c']);
    // back to complete: a and b weren't new again, a fix shows as such
    const next = compareRuns(known, result([finding('b'), finding('c')], { ranAt: 3_000 }));
    expect(next.changes).toMatchObject({ new: [], fixed: [{ id: 'a' }] });
  });
});

describe('the baseline and the exit code', () => {
  const open = [finding('a', { severity: 'critical' }), finding('b', { severity: 'medium' }), finding('c', { severity: 'note' })];

  it('by default every open finding counts, as before', () => {
    expect(countedForExit(open, { failOn: 'note' })).toHaveLength(3);
    expect(countedForExit([], { failOn: 'note' })).toHaveLength(0);
  });

  it('--fail-on: that severity or above', () => {
    expect(countedForExit(open, { failOn: 'high' }).map((f) => f.id)).toEqual(['a']);
    expect(countedForExit(open, { failOn: 'medium' }).map((f) => f.id)).toEqual(['a', 'b']);
  });

  it('--fail-on exploited: the ones in KEV, whatever their severity; with a severity too, either', () => {
    const kev = { cve: 'CVE-2021-44228', added: '2021-12-10' };
    const list = [...open, finding('d', { severity: 'low', kev }), finding('e', { severity: 'critical', kev })];
    expect(countedForExit(list, { exploited: true }).map((f) => f.id)).toEqual(['d', 'e']);
    expect(countedForExit(list, { failOn: 'high', exploited: true }).map((f) => f.id)).toEqual(['a', 'd', 'e']);
    expect(countedForExit(open, { exploited: true })).toEqual([]);
    // no severity and not "exploited": nothing counts
    expect(countedForExit(list, {})).toEqual([]);
    // a quality finding never counts; the baseline's don't either
    expect(countedForExit([finding('q', { check: 'sonarqube', quality: true, kev })], { exploited: true })).toEqual([]);
    const { baseline } = saveBaseline(undefined, { audit: result([list[3]]) }, { savedAt: 'x' });
    expect(countedForExit(list, { exploited: true, baseline }).map((f) => f.id)).toEqual(['e']);
  });

  it("--fail-on exploited: vulnerabilities whose check didn't read KEV can't be told", () => {
    const pkg = { name: 'x', version: '1.0.0', ecosystem: 'npm' };
    const vuln = (id: string, over: Partial<SecurityFinding> = {}) => finding(id, { package: pkg, severity: 'medium', ...over });
    const list = [
      vuln('a'),
      vuln('b', { kev: { cve: 'CVE-2021-44228', added: '2021-12-10' } }),
      vuln('c', { severity: 'critical' }),
      vuln('s', { check: 'image' }),
      vuln('e', { check: 'eol' }),
      finding('m', { check: 'semgrep' }),
      vuln('q', { check: 'sonarqube', quality: true }),
    ];
    const ids = (r: Parameters<typeof notCheckedForKev>[2], rule: ExitRule = { exploited: true }) =>
      notCheckedForKev(list, rule, r).map((f) => f.id);
    // KEV read by both checks: every one is told
    expect(ids({ audit: { kevChecked: true }, image: { kevChecked: true } })).toEqual([]);
    // not read by audit, a result without the mark for image: their vulnerabilities, but the listed one (it counts)
    expect(ids({ audit: { kevChecked: false }, image: {} })).toEqual(['a', 'c', 's']);
    expect(ids({})).toEqual(['a', 'c', 's']);
    // with a severity: not the ones that count for it anyway
    expect(ids({}, { failOn: 'high', exploited: true })).toEqual(['a', 's']);
    expect(ids({}, { failOn: 'note', exploited: true })).toEqual([]);
    // without "exploited" KEV decides nothing; the baseline's findings don't count either way
    expect(ids({}, { failOn: 'high' })).toEqual([]);
    const { baseline } = saveBaseline(undefined, { audit: result([list[0]]) }, { savedAt: 'x' });
    expect(ids({}, { exploited: true, baseline })).toEqual(['c', 's']);
  });

  it('--baseline: only what it lacks; a check it has no entry for counts in full; none saved yet: all count', () => {
    const { baseline, saved } = saveBaseline(
      undefined,
      { audit: result([finding('a'), finding('b')]) },
      { savedAt: '2026-12-02T10:00:00Z' },
    );
    expect(saved).toEqual(['audit']);
    expect(countedForExit(open, { failOn: 'note', baseline }).map((f) => f.id)).toEqual(['c']);
    expect(countedForExit([finding('x', { check: 'semgrep' })], { failOn: 'note', baseline })).toHaveLength(1);
    expect(countedForExit(open, { failOn: 'note', baseline: { savedAt: '', checks: {} } })).toHaveLength(3);
    // with --fail-on too: the backlog's critical doesn't count, a new medium is below the line
    expect(countedForExit(open, { failOn: 'high', baseline })).toHaveLength(0);
  });

  it("quality findings never count, whatever --fail-on, and the baseline keeps none; a quality check's security ones do", () => {
    const quality = finding('sonarqube-1', { check: 'sonarqube', severity: 'critical', area: 'app', quality: true });
    const security = finding('sonarqube-2', { check: 'sonarqube', severity: 'high', area: 'app' });
    expect(countedForExit([quality], { failOn: 'note' })).toEqual([]);
    expect(countedForExit([quality, security, ...open], { failOn: 'critical' }).map((f) => f.id)).toEqual(['a']);
    expect(countedForExit([quality, security], { failOn: 'high' }).map((f) => f.id)).toEqual(['sonarqube-2']);
    const r = saveBaseline(
      undefined,
      { audit: result([finding('a')]), sonarqube: result([quality, security], { check: 'sonarqube' }) },
      { savedAt: 'y' },
    );
    expect(r.saved).toEqual(['audit', 'sonarqube']);
    expect(r.baseline.checks.sonarqube?.ids).toEqual(['sonarqube-2']);
    expect(countedForExit([quality, security], { failOn: 'note', baseline: r.baseline })).toEqual([]);
  });

  it('saving: complete results replace their entry, partial ones add to it, failed ones keep it', () => {
    const before: Baseline = { savedAt: 'x', checks: { audit: { ranAt: 1, ids: ['a', 'b'] }, codeql: { ranAt: 1, ids: ['q'] } } };
    const r = saveBaseline(
      before,
      {
        audit: result([finding('c')], { reason: 'python worker: uv not found' }),
        codeql: result([], { check: 'codeql', status: 'error', reason: 'CodeQL failed' }),
        semgrep: result([finding('s', { check: 'semgrep' })], { check: 'semgrep' }),
      },
      { savedAt: 'y', commit: 'ccc' },
    );
    expect(r.saved).toEqual(['audit', 'semgrep']);
    expect(r.baseline).toMatchObject({ savedAt: 'y', commit: 'ccc' });
    expect(r.baseline.checks.audit?.ids.sort()).toEqual(['a', 'b', 'c']);
    expect(r.baseline.checks.codeql?.ids).toEqual(['q']);
    expect(r.baseline.checks.semgrep?.ids).toEqual(['s']);
  });
});

describe('reports', () => {
  const now = result([finding('b'), finding('c')]);
  now.changes = compareRuns(knownFromResult(earlier), now).changes;
  const results = { audit: now };
  const s = applySuppressions(now.findings, [], '2026-12-02', new Set(['audit']));
  const ctx = { generatedAt: 3_000, rootFromReport: '../..', checks: ['audit'] as const };

  it('the IDs new since the previous run', () => {
    expect([...newIds(results)]).toEqual(['c']);
  });

  it('Markdown: new marked, the change in the checks table, a Fixed section', () => {
    const md = renderReport(results, s, ctx);
    expect(md).toContain('## Open findings (2, 1 new)');
    expect(md).toMatch(/\[c\]\(#c\) 🆕/);
    expect(md).not.toMatch(/\[b\]\(#b\) 🆕/);
    expect(md).toMatch(/1 new · 1 fixed since .* \(aaa\)/);
    expect(md).toContain('## Fixed since the previous run (1)');
    expect(md).toMatch(/\| a \| .* \| Problem a \|/);
  });

  it('HTML: a new badge and its filter, the Fixed table', () => {
    const page = renderHtmlReport(results, s, { ...ctx, root: '/repo' });
    expect(page).toMatch(/id="c"[^>]*data-new="new"/);
    expect(page).toMatch(/id="b"[^>]*data-new="seen"/);
    expect(page).toContain('data-filter="new"');
    expect(page).toContain('Fixed since the previous run');
    expect(page).toMatch(/<code>a<\/code>/);
  });

  it('first run: no marks, no filter, no Fixed section', () => {
    const first = { audit: result([finding('b')]) };
    const s1 = applySuppressions(first.audit.findings, [], '2026-12-02', new Set(['audit']));
    expect(renderReport(first, s1, ctx)).not.toMatch(/🆕|Fixed since/);
    expect(renderHtmlReport(first, s1, { ...ctx, root: '/repo' })).not.toMatch(/data-filter="new"|Fixed since/);
  });
});

describe('SARIF', () => {
  const code = finding('codeql-1', {
    check: 'codeql',
    rule: 'js/xss',
    severity: 'high',
    score: 7.8,
    area: 'app',
    file: 'src\\app.ts',
    line: 12,
    url: 'https://codeql.github.com/codeql-query-help/javascript/js-xss/',
  });
  const dep = finding('audit-1', { severity: 'medium', package: { name: 'qs', version: '6.7.0', ecosystem: 'npm', fixedIn: '6.7.3' } });
  const muted = finding('audit-2', { rule: 'GHSA-other', severity: 'low' });
  const s: SuppressionCheck = {
    open: [code, dep],
    suppressed: [{ finding: muted, suppression: { id: 'audit-2', reason: 'Only reachable from our own admin scripts.' } }],
    unused: [],
    expired: [],
    invalid: [],
  };
  const log = toSarif(s, '0.5.0');
  const run = log.runs[0];

  it('one run, one rule per rule ID, GitHub severities from the score or the severity', () => {
    expect(log.version).toBe('2.1.0');
    expect(run.tool.driver).toMatchObject({ name: 'scanboard', version: '0.5.0' });
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual(['js/xss', 'GHSA-audit-1', 'GHSA-other']);
    expect(run.tool.driver.rules[0]).toMatchObject({
      helpUri: 'https://codeql.github.com/codeql-query-help/javascript/js-xss/',
      properties: { 'security-severity': '7.8', tags: ['security', 'codeql'] },
    });
    expect(run.tool.driver.rules[1].properties['security-severity']).toBe('5.5');
  });

  it("a rule's weaknesses and OWASP Top 10:2025 category as tags: a component is A03, code by its CWE", () => {
    const tagged = toSarif({ ...s, open: [{ ...code, cwe: ['CWE-79', 'CWE-116'] }, dep], suppressed: [] }, '0.9.0').runs[0];
    expect(tagged.tool.driver.rules.map((r) => r.properties.tags)).toEqual([
      ['security', 'codeql', 'external/cwe/cwe-079', 'external/cwe/cwe-116', 'owasp-top10-2025/a05'],
      ['security', 'audit', 'owasp-top10-2025/a03'],
    ]);
  });

  it('results: level, location with forward slashes, the ID as fingerprint, suppressions with their reason', () => {
    const [xss, qs, other] = run.results;
    expect(xss).toMatchObject({
      ruleId: 'js/xss',
      ruleIndex: 0,
      level: 'error',
      partialFingerprints: { 'scanboard/v1': 'codeql-1' },
      locations: [{ physicalLocation: { artifactLocation: { uri: 'src/app.ts', uriBaseId: '%SRCROOT%' }, region: { startLine: 12 } } }],
    });
    expect(qs).toMatchObject({ level: 'warning', locations: undefined, properties: { package: { name: 'qs', fixedIn: '6.7.3' } } });
    expect(qs.message.text).toContain('Fix: Upgrade it.');
    expect(other).toMatchObject({
      level: 'note',
      suppressions: [{ kind: 'external', status: 'accepted', justification: 'Only reachable from our own admin scripts.' }],
    });
  });
});

describe('SARIF: quality findings in a run of their own', () => {
  const sec = finding('semgrep-1', { check: 'semgrep', rule: 'xss' });
  const bug = finding('sonarqube-1', {
    check: 'sonarqube',
    rule: 'typescript:S2871',
    severity: 'high',
    area: 'app',
    file: 'src/a.ts',
    line: 3,
    quality: true,
  });
  const smell = finding('sonarqube-2', { check: 'sonarqube', rule: 'typescript:S1854', severity: 'low', area: 'app', quality: true });
  const vuln = finding('sonarqube-3', { check: 'sonarqube', rule: 'typescript:S5332', severity: 'medium', area: 'app' });
  // CodeQL's code-quality rules: a run of CodeQL's own
  const unused = finding('codeql-4', { check: 'codeql', rule: 'js/unused-local-variable', severity: 'note', area: 'app', quality: true });
  const s: SuppressionCheck = {
    open: [bug, sec, vuln],
    suppressed: [{ finding: smell, suppression: { id: 'sonarqube-2', reason: 'Kept for readability of the parser.' } }],
    unused: [],
    expired: [],
    invalid: [],
  };

  it("security in scanboard's run (SonarQube's security issues too); quality in SonarQube's, with its version, tagged quality", () => {
    const log = toSarif(s, '0.9.0', { sonarqube: 'SonarQube 26.12.0.136340' });
    expect(log.runs).toHaveLength(2);
    expect(log.runs[0].results.map((r) => r.ruleId)).toEqual(['xss', 'typescript:S5332']);
    expect(log.runs[0].tool.driver.rules[1].properties).toMatchObject({ tags: ['security', 'sonarqube'] });
    const [, quality] = log.runs;
    expect(quality.tool.driver).toMatchObject({ name: 'SonarQube', version: '26.12.0.136340' });
    expect(quality.tool.driver.rules.map((r) => r.id)).toEqual(['typescript:S2871', 'typescript:S1854']);
    expect(quality.tool.driver.rules[0].properties).toEqual({ 'problem.severity': 'error', tags: ['quality', 'sonarqube'] });
    expect(quality.tool.driver.rules[1].properties['problem.severity']).toBe('recommendation');
    expect(quality.results.map((r) => [r.ruleIndex, r.partialFingerprints['scanboard/v1'], !!r.suppressions])).toEqual([
      [0, 'sonarqube-1', false],
      [1, 'sonarqube-2', true],
    ]);
  });

  it('licence findings: out of the security run, in a run of their own tagged licence; out of the baseline and the exit code', () => {
    const copyleft = finding('audit-9', {
      check: 'audit',
      rule: 'licence/denied',
      severity: 'high',
      area: 'prod-dependency',
      licence: true,
    });
    const log = toSarif({ ...s, open: [...s.open, copyleft] }, '0.9.0');
    expect(log.runs.map((r) => r.tool.driver.name)).toEqual(['scanboard', 'scanboard licences', 'SonarQube']);
    expect(log.runs[0].results.map((r) => r.ruleId)).not.toContain('licence/denied');
    expect(log.runs[1].tool.driver.rules[0].properties).toEqual({ 'problem.severity': 'error', tags: ['licence', 'audit'] });
    expect(countedForExit([copyleft], { failOn: 'note' })).toEqual([]);
  });

  it("CodeQL's quality findings: a run of CodeQL's own, before SonarQube's (the checks' order)", () => {
    const log = toSarif({ ...s, open: [...s.open, unused] }, '0.9.0', { codeql: 'CodeQL 2.23.0', sonarqube: 'SonarQube 26.12.0.136340' });
    expect(log.runs.map((r) => [r.tool.driver.name, r.tool.driver.version])).toEqual([
      ['scanboard', '0.9.0'],
      ['CodeQL', '2.23.0'],
      ['SonarQube', '26.12.0.136340'],
    ]);
    expect(log.runs[1].tool.driver).toMatchObject({ informationUri: 'https://codeql.github.com/' });
    expect(log.runs[1].tool.driver.rules[0].properties).toEqual({ 'problem.severity': 'recommendation', tags: ['quality', 'codeql'] });
    expect(log.runs[0].results.map((r) => r.ruleId)).not.toContain('js/unused-local-variable');
  });

  it('no quality findings: no quality run; an unknown tool string: no version', () => {
    expect(toSarif({ ...s, open: [sec], suppressed: [] }, '0.9.0').runs).toHaveLength(1);
    expect(toSarif(s, '0.9.0', { sonarqube: 'something else' }).runs[1].tool.driver.version).toBeUndefined();
  });
});
