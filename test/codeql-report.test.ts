/**
 * The CodeQL report (src/codeql-report.mts): the findings read from SARIF (severity, CWEs, related locations, data
 * flow, code snippets: read from the file on disk when the SARIF has none, but only inside the repository, whatever
 * path the SARIF file gives), and the Markdown and HTML reports written from them.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import {
  isQualityRule,
  REPORT_FORMATS,
  insideRoot,
  loadFindings,
  plain,
  readWithMtime,
  severityLabel,
  where,
  writeReports,
  type Finding,
  type ReportFormat,
  type ReportMeta,
} from '../src/codeql-report.mjs';
import { tempDir } from './harness.mjs';

const base = mkdtempSync(join(tmpdir(), 'scanboard-codeql-report-'));
const root = join(base, 'repo');
afterAll(() => rmSync(base, { recursive: true, force: true }));

describe('insideRoot', () => {
  it('a path inside the root: resolved', () => {
    expect(insideRoot(root, 'src/app.ts')).toBe(resolve(root, 'src/app.ts'));
    expect(insideRoot(root, 'src/../app.ts')).toBe(resolve(root, 'app.ts'));
    expect(insideRoot(root, '..app.ts')).toBe(resolve(root, '..app.ts')); // a name starting with two dots
  });

  it('a path leaving the root, or the root itself: undefined', () => {
    expect(insideRoot(root, '../outside.txt')).toBeUndefined();
    expect(insideRoot(root, 'src/../../outside.txt')).toBeUndefined();
    expect(insideRoot(root, resolve(base, 'outside.txt'))).toBeUndefined();
    expect(insideRoot(root, '.')).toBeUndefined();
  });
});

describe('loadFindings: snippets from disk', () => {
  it('reads a file inside the repository, never one outside it', () => {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'app.ts'), 'const a = 1;\nconst b = req.query.x;\nconst c = 3;\n');
    writeFileSync(join(base, 'outside.txt'), 'SECRET=1\n');
    const result = (uri: string) => ({
      ruleId: 'js/test',
      message: { text: 'a finding' },
      locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
    });
    const sarifPath = join(base, 'results.sarif');
    writeFileSync(
      sarifPath,
      JSON.stringify({
        runs: [
          {
            tool: { driver: { rules: [{ id: 'js/test' }] } },
            results: [result('src/app.ts'), result('../outside.txt'), result(join(base, 'outside.txt'))],
          },
        ],
      }),
    );

    const { findings } = loadFindings(sarifPath, root)!;
    const byFile = new Map(findings.map((f) => [f.loc!.file, f]));
    expect(byFile.get('src/app.ts')!.snippet?.lines).toContain('const b = req.query.x;');
    expect(byFile.get('../outside.txt')!.snippet).toBeUndefined();
    expect(byFile.get(join(base, 'outside.txt'))!.snippet).toBeUndefined();
    expect(JSON.stringify(findings)).not.toContain('SECRET');
  });
});

// ---------- the findings read from SARIF, and the reports written from them ----------

/** A SARIF physical location. */
const at = (uri: string, startLine?: number, more: Record<string, unknown> = {}) => ({
  artifactLocation: { uri },
  region: startLine === undefined ? undefined : { startLine, ...more },
});

/** A run with every part loadFindings reads: severities from scores and levels, CWEs, related locations, data flow, snippets. */
function richSarif() {
  return {
    runs: [
      {
        tool: {
          driver: {
            semanticVersion: '2.23.0',
            rules: [
              {
                id: 'js/sql-injection',
                shortDescription: { text: 'Database query built from user-controlled sources' },
                fullDescription: { text: 'full description' },
                help: { text: 'plain help', markdown: '# SQL injection\n\nUse parameters.\n## Fix\nbind them' },
                properties: {
                  'security-severity': '9.1',
                  precision: 'high',
                  tags: ['security', 'external/cwe/cwe-089', 'external/cwe/cwe-0090'],
                },
              },
              { id: 'js/xss', name: 'XssName', properties: { 'security-severity': '7.0', tags: ['external/cwe/cwe-079'] } },
              { id: 'js/medium', properties: { 'security-severity': '4.0' } },
              { id: 'js/low', properties: { 'security-severity': '0.5' } },
              { id: 'js/zero', defaultConfiguration: { level: 'error' }, properties: { 'security-severity': '0' } },
              { id: 'js/nan', properties: { 'security-severity': 'n/a', 'problem.severity': 'warning' } },
            ],
          },
          extensions: [{ rules: [{ id: 'js/ext', fullDescription: { text: 'only a description' } }] }, {}],
        },
        invocations: [
          {
            toolExecutionNotifications: [
              { descriptor: { id: 'js/diagnostics/successfully-extracted-files' } },
              { descriptor: { id: 'js/diagnostics/successfully-extracted-files' } },
              { descriptor: { id: 'js/diagnostics/extraction-errors' } },
              {},
            ],
          },
          {},
        ],
        results: [
          {
            ruleId: 'js/low',
            message: { text: 'low one' },
            locations: [{ physicalLocation: at('b.ts', 3) }],
          },
          {
            ruleId: 'js/sql-injection',
            message: { text: 'This query depends on a [user-provided value](1) and [another](7).\nSecond <line>' },
            locations: [
              {
                physicalLocation: {
                  ...at('src/db query.ts', 4, { startColumn: 7, endLine: 5 }),
                  contextRegion: { startLine: 2, snippet: { text: 'line2\r\nline3 `x`\r\nline4\r\nline5\r\n' } },
                },
              },
            ],
            relatedLocations: [{ id: 1, physicalLocation: at('src/server.ts', 10) }, { id: 2 }],
            codeFlows: [
              {
                threadFlows: [
                  {
                    locations: [
                      { location: { physicalLocation: at('src/server.ts', 10), message: { text: 'req.query.`id`' } } },
                      { location: { physicalLocation: at('src/db query.ts', 4) } },
                      { location: {} },
                    ],
                  },
                ],
              },
              {},
            ],
            partialFingerprints: { primaryLocationLineHash: 'abc123:1' },
          },
          { ruleId: 'js/xss', message: { text: 'xss <script>' }, locations: [{ physicalLocation: at('a.ts', 1) }] },
          { rule: { id: 'js/medium' }, message: { text: 'medium' }, locations: [{ physicalLocation: at('a.ts') }] },
          { ruleId: 'js/zero', message: { text: 'zero score, error level' } },
          { ruleId: 'js/nan', message: { text: 'no score' } },
          { level: 'note', message: { text: 'nothing about the rule' } },
          { ruleId: 'js/ext', level: 'warning', message: { text: 'from an extension' }, locations: [{ physicalLocation: at('a.ts', 9) }] },
        ],
      },
      { tool: { driver: { semanticVersion: '9.9.9' } } },
    ],
  };
}

describe('loadFindings', () => {
  it('a SARIF file that is not there: undefined; one without runs: no findings', () => {
    const dir = tempDir();
    expect(loadFindings(join(dir, 'none.sarif'), dir)).toBeUndefined();
    writeFileSync(join(dir, 'empty.sarif'), '{}');
    expect(loadFindings(join(dir, 'empty.sarif'), dir)).toMatchObject({ findings: [], info: { rulesRun: 0 } });
  });

  it('every part of a result, and the findings in order of severity, score, file and line', () => {
    const dir = tempDir({ 'b.ts': 'b1\nb2\nb3\nb4\n', 'a.ts': Array.from({ length: 12 }, (_, i) => `a${i + 1}`).join('\n') });
    const sarifPath = join(dir, 'results.sarif');
    writeFileSync(sarifPath, JSON.stringify(richSarif()));
    const { findings, info } = loadFindings(sarifPath, dir)!;

    expect(info).toMatchObject({ codeqlVersion: '2.23.0', rulesRun: 7, filesExtracted: 2 });
    expect(findings.map((f) => [f.ruleId, f.severity, f.score])).toEqual([
      ['js/sql-injection', 'critical', 9.1],
      ['js/xss', 'high', 7],
      ['js/zero', 'high', 0], // score 0: the level decides
      ['js/medium', 'medium', 4],
      ['js/nan', 'medium', undefined], // problem.severity
      ['js/ext', 'medium', undefined], // the result's own level
      ['js/low', 'low', 0.5],
      ['(unknown rule)', 'note', undefined],
    ]);

    const sql = findings[0];
    expect(sql).toMatchObject({
      ruleName: 'Database query built from user-controlled sources',
      description: 'full description',
      help: '# SQL injection\n\nUse parameters.\n## Fix\nbind them',
      precision: 'high',
      cwes: ['CWE-89', 'CWE-90'],
      loc: { file: 'src/db query.ts', line: 4, column: 7, endLine: 5 },
      snippet: { startLine: 2, lines: ['line2', 'line3 `x`', 'line4', 'line5'], from: 4, to: 5 },
      flow: [
        { text: 'req.query.`id`', loc: { file: 'src/server.ts', line: 10 } },
        { text: '', loc: { file: 'src/db query.ts', line: 4 } },
      ],
      pathCount: 2,
      fingerprint: 'abc123:1',
    });
    expect(sql.message).toEqual([
      { text: 'This query depends on a ' },
      { text: 'user-provided value', loc: { file: 'src/server.ts', line: 10, column: undefined, endLine: undefined } },
      { text: ' and ' },
      { text: 'another', loc: undefined }, // no related location 7
      { text: '.\nSecond <line>' },
    ]);
    expect(findings.find((f) => f.ruleId === 'js/xss')!.ruleName).toBe('XssName');
    expect(findings.find((f) => f.ruleId === 'js/ext')).toMatchObject({ ruleName: 'js/ext', description: 'only a description' });
    expect(findings.find((f) => f.ruleId === 'js/zero')!.loc).toBeUndefined();
    // no line: no snippet; from the file on disk: two lines around the reported one
    expect(findings.find((f) => f.ruleId === 'js/medium')!.snippet).toBeUndefined();
    expect(findings.find((f) => f.ruleId === 'js/ext')!.snippet).toMatchObject({
      startLine: 7,
      lines: ['a7', 'a8', 'a9', 'a10', 'a11'],
      from: 9,
      to: 9,
    });
    expect(findings.find((f) => f.ruleId === 'js/low')!.snippet).toMatchObject({ startLine: 1, lines: ['b1', 'b2', 'b3', 'b4', ''] });
  });

  it('a snippet from a file changed after the scan is stale; a long region is cut after 30 lines', () => {
    const dir = tempDir({ 'big.ts': Array.from({ length: 60 }, (_, i) => `l${i + 1}`).join('\n') });
    const sarifPath = join(dir, 'results.sarif');
    writeFileSync(
      sarifPath,
      JSON.stringify({
        runs: [
          {
            tool: { driver: {} },
            results: [{ ruleId: 'r', message: { text: 'm' }, locations: [{ physicalLocation: at('big.ts', 5, { endLine: 50 }) }] }],
          },
        ],
      }),
    );
    const scanned = Date.now() / 1000 - 3600;
    utimesSync(sarifPath, scanned, scanned);
    const [f] = loadFindings(sarifPath, dir)!.findings;
    expect(f.snippet).toMatchObject({ startLine: 3, from: 5, to: 50, stale: true });
    expect(f.snippet!.lines).toHaveLength(33); // lines 3 to 35: 30 after the first reported line
    expect(loadFindings(sarifPath, dir)!.info.rulesRun).toBe(0);

    // the file older than the scan: not stale
    utimesSync(join(dir, 'big.ts'), scanned - 60, scanned - 60);
    expect(loadFindings(sarifPath, dir)!.findings[0].snippet!.stale).toBe(false);
  });

  it('readWithMtime: a missing file or a folder is undefined', () => {
    const dir = tempDir({ 'x.txt': 'hello' });
    expect(readWithMtime(join(dir, 'x.txt'))).toMatchObject({ text: 'hello' });
    expect(readWithMtime(join(dir, 'nope.txt'))).toBeUndefined();
    expect(readWithMtime(dir)).toBeUndefined();
  });
});

describe('the helpers the scanner prints with', () => {
  it('where, plain, severityLabel', () => {
    expect(where(undefined)).toBe('(no location)');
    expect(where({ file: 'a.ts' })).toBe('a.ts');
    expect(where({ file: 'a.ts', line: 3 })).toBe('a.ts:3');
    expect(plain([{ text: 'a ' }, { text: 'b', loc: { file: 'x' } }])).toBe('a b');
    expect(severityLabel({ severity: 'high', score: 7 } as Finding)).toBe('High 7.0');
    expect(severityLabel({ severity: 'note' } as Finding)).toBe('Note');
  });
});

describe('writeReports', () => {
  /** The rich findings, reported in <root>/out/results.md / .html. */
  function report(formats: ReportFormat[], meta: ReportMeta = []) {
    const root = tempDir({ 'a.ts': 'a1\n\na3\n' });
    const sarifPath = join(root, 'results.sarif');
    writeFileSync(sarifPath, JSON.stringify(richSarif()));
    const { findings } = loadFindings(sarifPath, root)!;
    mkdirSync(join(root, 'out'));
    const written = writeReports(formats, join(root, 'out', 'results'), findings, meta, root);
    return { root, written, read: (f: ReportFormat) => readFileSync(written.get(f)!, 'utf8') };
  }

  /** One finding with the given snippet and data flow. */
  const finding = (o: Partial<Finding>): Finding => ({
    ruleId: 'r',
    ruleName: 'R',
    severity: 'low',
    cwes: [],
    message: [{ text: 'm' }],
    flow: [],
    pathCount: 0,
    ...o,
  });

  it('only the formats asked for, at <base>.<format>', () => {
    const { root, written } = report(['md']);
    expect([...written]).toEqual([['md', join(root, 'out', 'results.md')]]);
    expect(existsSync(join(root, 'out', 'results.html'))).toBe(false);
  });

  it('Markdown: the meta, the summary, each finding with its location, code, data flow and rule help', () => {
    const { read } = report(
      ['md', 'html'],
      [
        ['Commit', 'abc1234'],
        ['SARIF', 'C:\\repo\\.scanboard\\codeql\\results.sarif'],
        ['Pack', 'codeql/javascript-queries@1.0.0'],
        ['Odd', 'a_b*c `x/y`'],
      ],
    );
    const md = read('md');
    expect(md).toMatch(/^# CodeQL report\n\n- \*\*Commit:\*\* abc1234\n/);
    expect(md).toContain('- **SARIF:** `C:\\repo\\.scanboard\\codeql\\results.sarif`');
    expect(md).toContain('- **Pack:** `codeql/javascript-queries@1.0.0`');
    expect(md).toContain('- **Odd:** a\\_b\\*c \\`x/y\\`'); // a backtick inside: escaped, not code
    expect(md).toContain('**8 finding(s):** 1 critical · 2 high · 3 medium · 1 low · 1 note');
    expect(md).toContain('| Database query built from user-controlled sources (`js/sql-injection`) | Critical 9.1 | 1 |');
    expect(md).toContain('### 1. Database query built from user-controlled sources · Critical 9.1');
    expect(md).toContain(
      '`js/sql-injection` · precision high · [CWE-89](https://cwe.mitre.org/data/definitions/89.html), [CWE-90](https://cwe.mitre.org/data/definitions/90.html)',
    );
    // links relative to the report's folder, the space encoded
    expect(md).toContain('**Location:** [src/db query.ts:4](../src/db%20query.ts#L4)');
    expect(md).toContain(
      '> This query depends on a user-provided value ([src/server.ts:10](../src/server.ts#L10)) and another.\n> Second &lt;line&gt;',
    );
    // a backtick run of 1 in the code: the fence stays 3; the reported lines 4–5 marked
    expect(md).toContain('```ts\n  2 | line2\n  3 | line3 `x`\n> 4 | line4\n> 5 | line5\n```');
    expect(md).toContain(
      "**Data flow** (2 steps, first of 2 paths):\n\n1. [src/server.ts:10](../src/server.ts#L10) · `req.query.'id'`\n2. [src/db query.ts:4](../src/db%20query.ts#L4)\n",
    );
    // the rule's own headings pushed below the finding's
    expect(md).toContain(
      '<details><summary>About this rule</summary>\n\n#### SQL injection\n\nUse parameters.\n##### Fix\nbind them\n\n</details>',
    );
    expect(md).toContain('**Location:** (no location)');
    expect(md).toContain('<details><summary>About this rule</summary>\n\nonly a description');
  });

  it('Markdown: a longer fence around code with backticks in it, the stale warning, a one-path flow', () => {
    const root = tempDir();
    const f = finding({
      loc: { file: 'q.md', line: 2 },
      snippet: { startLine: 1, lines: ['x', '```js', 'y'], from: 2, to: 2, stale: true },
      flow: [{ text: '', loc: { file: 'q.md', line: 1 } }],
      pathCount: 1,
    });
    const md = readFileSync(writeReports(['md'], join(root, 'r'), [f], [], root).get('md')!, 'utf8');
    expect(md).toContain('*⚠ This file changed after the scan');
    expect(md).toContain('````\n  1 | x\n> 2 | ```js\n  3 | y\n````'); // no language for .md
    expect(md).toContain('**Data flow** (1 steps):\n\n1. [q.md:1](q.md#L1)\n');
    expect(md).not.toContain('About this rule');
  });

  it('HTML: escaped text, severity chips, VS Code links, the snippet and the data flow', () => {
    const { root, read } = report(['html'], [['Commit', '<abc> & "x"']]);
    const html = read('html');
    const fileUrl = (f: string) => `vscode://file/${encodeURI(join(root, f).replace(/\\/g, '/'))}`;
    expect(html).toMatch(/^<!doctype html>/);
    expect(html).toContain('<dt>Commit</dt><dd>&lt;abc&gt; &amp; &quot;x&quot;</dd>');
    expect(html).toContain('<div class="chip sev-critical"><b>1</b> critical</div>');
    expect(html).toContain('<div class="chip sev-medium"><b>3</b> medium</div>');
    expect(html).toContain('<span class="sev sev-critical">Critical 9.1</span>');
    expect(html).toContain(`<a class="loc" href="${fileUrl('src/db query.ts')}:4:7">src/db query.ts:4</a>`);
    expect(html).toContain(`<a class="ref" href="${fileUrl('src/server.ts')}:10" title="src/server.ts:10">user-provided value</a>`);
    expect(html).toContain(`<a class="loc" href="${fileUrl('a.ts')}">a.ts</a>`); // no line
    expect(html).toContain('xss &lt;script&gt;');
    expect(html).not.toContain('xss <script>');
    expect(html).toContain('<span class="ln hit"><span class="n">4</span>line4</span>');
    expect(html).toContain('<span class="ln"><span class="n">2</span>line2</span>');
    expect(html).toContain('<span class="ln"><span class="n">2</span> </span>'); // a.ts's empty second line
    expect(html).toContain('(2 steps, first of 2 paths)');
    expect(html).toContain(' <code>req.query.`id`</code></li>');
    expect(html).toContain('<a href="https://cwe.mitre.org/data/definitions/89.html">CWE-89</a>');
    expect(html).toContain('<pre class="help"># SQL injection');
    expect(html).toContain('<p class="where">(no location)</p>');
    expect(html).toContain('<h2>Findings</h2>');
  });

  it('HTML: the stale warning, the severities with no finding faded, a one-path flow', () => {
    const root = tempDir();
    const f = finding({
      loc: { file: 'x.ts', line: 1 },
      snippet: { startLine: 1, lines: ['x'], from: 1, to: 1, stale: true },
      flow: [{ text: '', loc: { file: 'x.ts', line: 1 } }],
      pathCount: 1,
    });
    const html = readFileSync(writeReports(['html'], join(root, 'r'), [f], [], root).get('html')!, 'utf8');
    expect(html).toContain('<p class="stale">⚠ This file changed after the scan');
    expect(html).toContain('<div class="chip sev-critical zero"><b>0</b> critical</div>');
    expect(html).toContain('<span class="muted">(1 steps)</span>');
  });

  it('no findings: both reports say so', () => {
    const root = tempDir();
    const written = writeReports([...REPORT_FORMATS], join(root, 'results'), [], [['Commit', 'abc']], root);
    expect(readFileSync(written.get('md')!, 'utf8')).toBe('# CodeQL report\n\n- **Commit:** abc\n\n## Summary\n\nNo findings. ✅\n');
    const html = readFileSync(written.get('html')!, 'utf8');
    expect(html).toContain('<p class="clean">No findings ✅</p>');
    expect(html).not.toContain('<h2>Findings</h2>');
  });
});

describe("isQualityRule: a code-quality suite's rule, by its tags", () => {
  it('tagged quality and not security; no tags: not', () => {
    expect(isQualityRule(['quality', 'maintainability', 'useless-code'])).toBe(true);
    expect(isQualityRule(['quality', 'reliability', 'correctness', 'external/cwe/cwe-570'])).toBe(true);
    expect(isQualityRule(['security', 'external/cwe/cwe-079'])).toBe(false);
    expect(isQualityRule(['quality', 'security'])).toBe(false);
    expect(isQualityRule()).toBe(false);
  });
});
