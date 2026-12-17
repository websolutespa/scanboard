/**
 * `scanboard tool codeql` (src/codeql.mts), run in a temporary repository with CodeQL faked (test/harness.mts): the
 * languages it picks per project, the commands it starts and with which arguments, the database reused or rebuilt,
 * the query pack downloaded or not, the files it writes, what it prints and its exit code.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { calls, fakeTools, runScript, tempDir, tempRepo, tool, type Call, type Handler, type Reply } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const PACKS = {
  javascript: 'codeql/javascript-queries',
  python: 'codeql/python-queries',
  csharp: 'codeql/csharp-queries',
  actions: 'codeql/actions-queries',
} as const;
type Language = keyof typeof PACKS;

/** A result of the rule `<lang>/rule` in `file`. */
const result = (lang: string, file: string, line = 1, text = `${lang} finding\nsecond line`) => ({
  ruleId: `${lang}/rule`,
  message: { text },
  locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line } } }],
});

/** The SARIF `database analyze` writes for a language: the results' rules (scored 8.0), the results, two extracted files. */
const sarif = (lang: string, results: { ruleId: string }[]) =>
  JSON.stringify({
    runs: [
      {
        tool: {
          driver: {
            semanticVersion: '2.23.0',
            rules: [...new Set(results.map((r) => r.ruleId))].map((id) => ({ id, properties: { 'security-severity': '8.0' } })),
          },
        },
        invocations: [
          {
            toolExecutionNotifications: [
              { descriptor: { id: `${lang}/diagnostics/successfully-extracted-files` } },
              { descriptor: { id: `${lang}/diagnostics/successfully-extracted-files` } },
            ],
          },
        ],
        results,
      },
    ],
  });

interface FakeCodeql {
  /** the query packs installed before the scan (each in versions 1.9.2, 1.10.0 and 1.0.0) */
  installed?: Language[];
  /** the results each language's analysis finds (default none) */
  results?: Partial<Record<Language, { ruleId: string }[]>>;
  /** answers instead of the usual success */
  download?: Reply;
  create?: Reply;
  analyze?: Reply;
  /** stdout of `resolve packs` instead of the installed packs */
  resolve?: string;
  /** answers for one language's commands instead: its pack download, its database build, its analysis */
  only?: Partial<Record<Language, { download?: Reply; create?: Reply; analyze?: Reply }>>;
  /** called on `database create`, while the scan runs */
  onCreate?: (call: Call) => void;
}

/** The CodeQL CLI, as the real one: packs downloaded become installed, `database create` makes the database, `analyze` writes the SARIF. */
function fakeCodeql(o: FakeCodeql = {}): Handler {
  const installed = new Set<string>((o.installed ?? []).map((l) => PACKS[l]));
  const languageOfPack = (pack: string) => (Object.keys(PACKS) as Language[]).find((l) => PACKS[l] === pack);
  const languageOfCli = (arg: string) =>
    (({ 'javascript-typescript': 'javascript' }) as Record<string, Language>)[arg] ?? (arg as Language);
  return tool('codeql', (call) => {
    const [a0, a1, a2] = call.args;
    if (a0 === 'resolve') {
      const found = Object.fromEntries([...installed].map((p) => [p, { '1.9.2': {}, '1.10.0': {}, '1.0.0': {} }]));
      return {
        stdout:
          o.resolve ??
          JSON.stringify({
            steps: [
              { type: 'by-name-and-version', found },
              { type: 'by-name-and-version' },
              { type: 'by-name-and-version', found }, // the same versions in two caches
              { type: 'other', found: Object.fromEntries([...installed].map((p) => [p, { '9.9.9': {} }])) }, // not the pack cache
            ],
          }),
      };
    }
    if (a0 === 'pack' && a1 === 'download') {
      const r = o.only?.[languageOfPack(a2)!]?.download ?? o.download ?? {};
      if (!r.status && !r.error) installed.add(a2);
      return r;
    }
    if (a0 === 'database' && a1 === 'create') {
      o.onCreate?.(call);
      const create = o.only?.[languageOfCli(call.args[3].replace('--language=', ''))]?.create ?? o.create;
      if (create) return create;
      return { effect: () => (mkdirSync(a2, { recursive: true }), writeFileSync(join(a2, 'codeql-database.yml'), 'x')) };
    }
    if (a0 === 'database' && a1 === 'analyze') {
      const lang = call.args[3].replace(/^codeql\/(\w+)-queries:.*$/, '$1') as Language;
      const analyze = o.only?.[lang]?.analyze ?? o.analyze;
      if (analyze) return analyze;
      const output = call.args.find((a) => a.startsWith('--output='))!.slice('--output='.length);
      return { effect: () => writeFileSync(output, sarif(lang, o.results?.[lang] ?? [])) };
    }
    return { status: 9, stderr: `unexpected codeql ${call.args.join(' ')}` };
  });
}

/**
 * A repository with these files (the data folder git-ignored unless `.gitignore` is given), and the scanner run in it
 * with a CodeQL CLI that keeps its path from run to run (the fingerprint holds it).
 */
function setup(files: Record<string, string>) {
  const repo = tempRepo({ '.gitignore': '/.scanboard/\n', ...files });
  const cli = join(tempDir(), 'codeql', 'codeql');
  const home = tempDir();
  const data = join(repo, '.scanboard', 'codeql');
  const run = (argv: string[] = [], env: Record<string, string | undefined> = {}) =>
    scan(repo, argv, { CODEQL: cli, LOCALAPPDATA: home, HOME: home, SCANBOARD_DATA_DIR: undefined, ...env });
  /** the arguments of every codeql command started */
  const codeqlCalls = () => calls().filter((c) => c.cmd === cli);
  return { repo, cli, data, run, codeqlCalls };
}

/** The scanner in `cwd`; its scan.lock goes in its 'exit' listener, which runScript runs as the process ending would. */
const scan = (cwd: string, argv: string[], env: Record<string, string | undefined>) => runScript('codeql', { cwd, argv, env });

const config = (o: object) => JSON.stringify(o);
const lines = (s: string, re: RegExp) => s.split('\n').filter((l) => re.test(l));

describe('scanboard tool codeql: usage errors', () => {
  it('--help: the usage, exit 0, nothing started', async () => {
    const { run, codeqlCalls } = setup({});
    fakeTools(fakeCodeql());
    const r = await run(['--help']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/^Usage: scanboard tool codeql /);
    expect(r.out).toMatch(/--language <l> +only this language: javascript, python, csharp/);
    expect(codeqlCalls()).toEqual([]);
  });

  it.each([
    [['--bogus'], /Unknown option '--bogus'[\s\S]*Usage: scanboard tool codeql/],
    [['--report', 'pdf'], /Unknown report format "pdf": use md, html/],
    [['--report', 'md, PDF'], /Unknown report format "pdf"/],
    [['--report-only', '--rebuild'], /--report-only skips the scan, so --rebuild and --update-queries have no effect/],
    [['--report-only', '--update-queries'], /--report-only skips the scan/],
    [['--language', 'ruby'], /Unknown language "ruby": use javascript, python, csharp, actions\./],
  ])('%j: exit 2 with the problem', async (argv, message) => {
    const { run, codeqlCalls } = setup({});
    fakeTools(fakeCodeql());
    const r = await run(argv);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(message);
    expect(codeqlCalls()).toEqual([]);
  });

  it('a config that is not valid: exit 2 before anything', async () => {
    const { run, data } = setup({ 'scanboard.json': '{ "nope": 1 }' });
    fakeTools(fakeCodeql());
    const r = await run();
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/unknown setting "nope"/);
    expect(existsSync(data)).toBe(false);
  });

  it('only projects in a language CodeQL does not analyze: exit 2, saying which', async () => {
    const { run } = setup({ 'scanboard.json': config({ projects: [{ type: 'php', path: 'site' }] }) });
    fakeTools(fakeCodeql());
    const r = await run();
    expect(r.code).toBe(2);
    expect(r.err).toBe('No language to analyze: none of the projects (php site) is in a language this scan covers.');
  });

  it('no CodeQL CLI anywhere: exit 2 with where to install it', async () => {
    const { run, data } = setup({ 'package.json': '{}' });
    fakeTools(); // where.exe / which: not found
    const r = await run([], { CODEQL: undefined });
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/^CodeQL CLI not found: install it in a folder of its own/);
    expect(calls().some((c) => /^(where|which)/.test(c.cmd))).toBe(true);
    expect(existsSync(join(data, 'scan.lock'))).toBe(false);
  });
});

describe('scanboard tool codeql: a scan', () => {
  it('one database per language of the projects: the commands, the files, the findings, exit 1', async () => {
    const { repo, cli, data, run, codeqlCalls } = setup({
      'scanboard.json': config({
        projects: [
          { type: 'node', path: 'web' },
          { type: 'python', path: 'py' },
          { type: 'dotnet', path: 'api/Api.csproj' },
          { type: 'php', path: 'site' },
        ],
      }),
      'web/package.json': '{}',
      'web/app.js': 'const a = 1;\nconst b = req.query.x;\n',
      'py/app.py': 'import os\n',
      'api/Api.csproj': '<Project />',
      'api/Program.cs': 'class P {}\n',
    });
    let lockedDuringScan = false;
    fakeTools(
      fakeCodeql({
        results: { javascript: [result('js', 'web/app.js', 2)], python: [result('py', 'py/app.py')] },
        onCreate: () => (lockedDuringScan ||= existsSync(join(data, 'scan.lock'))),
      }),
    );
    const r = await run(['--report', 'md', '--report', 'html']);
    expect(r.code).toBe(1);

    // the languages in their order, and nothing for php
    expect(r.out).toMatch(/CodeQL scan · JavaScript\/TypeScript, Python, C# · root .* · report md,html/);
    expect(r.out).toMatch(/▶ \[1\/12\] Locate CodeQL CLI/);
    expect(r.out).toContain(`  using ${cli}`);
    const args = codeqlCalls().map((c) => c.args);
    expect(codeqlCalls().every((c) => c.cwd === repo)).toBe(true);
    const config_ = join(data, 'config.yml');
    for (const [lang, cliName, extra] of [
      ['javascript', 'javascript-typescript', []],
      ['python', 'python', []],
      ['csharp', 'csharp', ['--build-mode=none']],
    ] as const) {
      const db = join(data, lang, 'db');
      // not installed: downloaded, never with --download at analysis
      expect(args).toContainEqual(['pack', 'download', PACKS[lang]]);
      expect(r.out).toContain(`  not installed: downloading the latest ${PACKS[lang]}`);
      expect(args).toContainEqual([
        'database',
        'create',
        db,
        `--language=${cliName}`,
        ...extra,
        `--source-root=${repo}`,
        `--codescanning-config=${config_}`,
        '--overwrite',
        '--quiet',
      ]);
      expect(args).toContainEqual([
        'database',
        'analyze',
        db,
        `${PACKS[lang]}:codeql-suites/${lang}-security-extended.qls`,
        `${PACKS[lang]}:codeql-suites/${lang}-code-quality.qls`,
        '--format=sarif-latest',
        `--output=${join(data, lang, 'results.sarif')}`,
        '--sarif-add-snippets',
        '--sarif-include-query-help=always',
      ]);
      // the newest installed version, compared as numbers
      expect(JSON.parse(readFileSync(join(data, lang, 'query-pack.json'), 'utf8'))).toMatchObject({
        version: '1.10.0',
        checkedAt: expect.any(Number),
      });
      expect(readFileSync(join(data, lang, 'db.fingerprint'), 'utf8')).toMatch(/^[0-9a-f]{64}\n$/);
    }
    expect(args.some((a) => a.includes('--download'))).toBe(false);
    // one language after the other
    expect(args.filter((a) => a[0] === 'database').map((a) => `${a[1]} ${a[2].split(/[\\/]/).at(-2)}`)).toEqual([
      'create javascript',
      'analyze javascript',
      'create python',
      'analyze python',
      'create csharp',
      'analyze csharp',
    ]);
    expect(r.out).toContain('  rebuilding: no database yet');

    // what the extractors skip: each project's dependencies and the data folder
    const yml = readFileSync(config_, 'utf8');
    expect(yml).toMatch(/^paths-ignore:\n/);
    expect(yml).toContain('  - "web/node_modules"');
    expect(yml).toContain('  - ".scanboard"');

    // the findings, highest first, and where the output is
    expect(r.out).toContain('\n2 finding(s)');
    expect(r.out).toContain('  [High 8.0] js/rule  web/app.js:2\n    js finding');
    expect(r.out).toContain('  [High 8.0] py/rule  py/app.py:1\n    py finding');
    expect(r.out).not.toContain('second line');
    expect(r.out).toContain(`  SARIF     ${join(data, 'csharp', 'results.sarif')}`);
    expect(r.out).toContain(`  Markdown  ${join(data, 'results.md')}`);
    expect(r.out).toMatch(/ {2}HTML {6}file:\/\/\/.*\/\.scanboard\/codeql\/results\.html/);
    expect(r.out).toMatch(/Done in /);

    // the reports: every language together, with the scan's facts
    const md = readFileSync(join(data, 'results.md'), 'utf8');
    expect(md).toMatch(/- \*\*Commit:\*\* [0-9a-f]{7,}\n/);
    expect(md).not.toContain('uncommitted changes');
    expect(md).toContain('- **JavaScript/TypeScript database:** rebuilt (no database yet)');
    expect(md).toContain('- **C# query pack:** `codeql/csharp-queries@1.10.0`');
    expect(md).toContain('- **Python rules run:** 1');
    expect(md).toContain('- **Python files scanned:** 2');
    expect(md).toContain('- **CodeQL:** 2.23.0');
    expect(md).toMatch(/- \*\*Duration:\*\* /);
    expect(md).toContain('**2 finding(s):** 2 high');
    expect(existsSync(join(data, 'results.html'))).toBe(true);

    // locked while it ran, unlocked after
    expect(lockedDuringScan).toBe(true);
    expect(existsSync(join(data, 'scan.lock'))).toBe(false);
  });

  it('nothing found: exit 0, a hint about the reports', async () => {
    const { run, data } = setup({ 'package.json': '{}', 'index.js': 'x\n' });
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run();
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/CodeQL scan · JavaScript\/TypeScript · root /);
    expect(r.out).toContain('\n0 finding(s)');
    expect(r.out).toContain('  (add --report md,html for a readable report)');
    expect(r.out).toMatch(/▶ \[5\/5\] Read SARIF results/);
    expect(existsSync(join(data, 'results.md'))).toBe(false);
  });

  it('no project found: JavaScript, as always', async () => {
    const { run, codeqlCalls } = setup({ 'README.md': '# x\n' });
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run();
    expect(r.code).toBe(0);
    expect(
      codeqlCalls()
        .filter((c) => c.args[1] === 'create')
        .map((c) => c.args[3]),
    ).toEqual(['--language=javascript-typescript']);
  });

  it('"codeql.quality": false: the security-extended suite alone', async () => {
    const { run, codeqlCalls } = setup({ 'package.json': '{}', 'scanboard.json': config({ codeql: { quality: false } }) });
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run();
    expect(r.code).toBe(0);
    expect(r.out).toContain('JavaScript/TypeScript: security-extended queries');
    const analyze = codeqlCalls().find((c) => c.args[1] === 'analyze')!.args;
    expect(analyze.filter((a) => a.endsWith('.qls'))).toEqual(['codeql/javascript-queries:codeql-suites/javascript-security-extended.qls']);
  });

  it('--language: only the languages asked for, in their usual order', async () => {
    const { run, codeqlCalls, data } = setup({ 'package.json': '{}', 'app.py': 'x\n' });
    fakeTools(fakeCodeql({ installed: ['javascript', 'python', 'csharp'] }));
    const r = await run(['--language', 'python', '--language', 'csharp']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/CodeQL scan · Python, C# · /);
    expect(
      codeqlCalls()
        .filter((c) => c.args[1] === 'create')
        .map((c) => c.args[3]),
    ).toEqual(['--language=python', '--language=csharp']);
    expect(existsSync(join(data, 'javascript'))).toBe(false);
  });

  it('unchanged sources: the database reused; a change rebuilds only the languages whose sources it touches', async () => {
    const { repo, run, codeqlCalls } = setup({
      'scanboard.json': config({
        projects: [
          { type: 'node', path: '.' },
          { type: 'python', path: 'py' },
        ],
      }),
      'package.json': '{}',
      'py/app.py': 'x = 1\n',
      'README.md': 'one\n',
    });
    fakeTools(fakeCodeql());
    expect((await run()).code).toBe(0);

    fakeTools(fakeCodeql({ installed: ['javascript', 'python'] }));
    const again = await run();
    expect(again.code).toBe(0);
    expect(codeqlCalls().filter((c) => c.args[1] === 'create')).toEqual([]);
    expect(lines(again.out, /sources unchanged since the last build: reusing the database/)).toHaveLength(2);
    // packs checked moments ago: no download
    expect(codeqlCalls().filter((c) => c.args[0] === 'pack')).toEqual([]);
    expect(again.out).toMatch(
      /codeql\/python-queries@1\.10\.0, checked for updates 0 day\(s\) ago \(every 14 days; --update-queries now\)/,
    );
    expect(again.out).toMatch(/fingerprint [0-9a-f]{12} over \d+ files \(previous: [0-9a-f]{12}\)/);

    // a README change: JavaScript (every file) rebuilt, Python (its own sources) reused
    writeFileSync(join(repo, 'README.md'), 'two\n');
    fakeTools(fakeCodeql({ installed: ['javascript', 'python'] }));
    const changed = await run(['--report', 'md']);
    expect(changed.out).toContain('  rebuilding: sources changed');
    expect(
      codeqlCalls()
        .filter((c) => c.args[1] === 'create')
        .map((c) => c.args[3]),
    ).toEqual(['--language=javascript-typescript']);
    const md = readFileSync(join(repo, '.scanboard', 'codeql', 'results.md'), 'utf8');
    expect(md).toContain('- **JavaScript/TypeScript database:** rebuilt (sources changed)');
    expect(md).toContain('- **Python database:** reused (sources unchanged)');
    expect(md).toContain(' + uncommitted changes');

    // a Python source: Python too
    writeFileSync(join(repo, 'py', 'app.py'), 'x = 2\n');
    fakeTools(fakeCodeql({ installed: ['javascript', 'python'] }));
    await run();
    expect(
      codeqlCalls()
        .filter((c) => c.args[1] === 'create')
        .map((c) => c.args[3]),
    ).toEqual(['--language=javascript-typescript', '--language=python']);

    // --rebuild: both, whatever changed
    fakeTools(fakeCodeql({ installed: ['javascript', 'python'] }));
    const rebuilt = await run(['--rebuild']);
    expect(rebuilt.out).toMatch(/· --rebuild/);
    expect(lines(rebuilt.out, /rebuilding: --rebuild given/)).toHaveLength(2);
  });

  it('a tracked file deleted from the working tree: left out of the fingerprint', async () => {
    const { repo, run } = setup({ 'package.json': '{}', 'a.js': '1\n', 'b.js': '2\n' });
    rmSync(join(repo, 'b.js'));
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run();
    // .gitignore, package.json, a.js
    expect(r.out).toMatch(/fingerprint [0-9a-f]{12} over 3 files \(previous: none\)/);
  });

  it('a data folder not git-ignored: its own output left out of the fingerprint, nothing rebuilt', async () => {
    const { run, codeqlCalls } = setup({ '.gitignore': '', 'package.json': '{}', 'a.js': '1\n' });
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    expect((await run()).out).toMatch(/fingerprint [0-9a-f]{12} over 3 files \(previous: none\)/);
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const again = await run();
    expect(again.out).toMatch(/fingerprint [0-9a-f]{12} over 3 files \(previous: [0-9a-f]{12}\)/);
    expect(again.out).toMatch(/sources unchanged since the last build: reusing the database/);
    expect(codeqlCalls().filter((c) => c.args[1] === 'create')).toEqual([]);
  });

  it('what git ignores: in paths-ignore, out of the fingerprint; a new ignored folder rebuilds nothing', async () => {
    const { repo, data, run, codeqlCalls } = setup({
      '.gitignore': '/.scanboard/\ncoverage/\n*.log\n',
      'package.json': '{}',
      'a.js': '1\n',
      'coverage/lcov-report/x.js': 'var x;\n',
      'debug.log': 'x\n',
    });
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run();
    expect(r.code).toBe(0);
    expect(r.out).toContain('  skipped as git ignores them: coverage, debug.log');
    expect(readFileSync(join(data, 'config.yml'), 'utf8')).toBe(
      'paths-ignore:\n  - "node_modules"\n  - ".next"\n  - ".scanboard"\n  - "coverage"\n  - "debug.log"\n',
    );

    mkdirSync(join(repo, 'dist'));
    writeFileSync(join(repo, 'dist', 'bundle.js'), 'var y;\n');
    appendFileSync(join(repo, '.git', 'info', 'exclude'), 'dist/\n');
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const again = await run();
    expect(again.out).toMatch(/sources unchanged since the last build: reusing the database/);
    expect(codeqlCalls().filter((c) => c.args[1] === 'create')).toEqual([]);
    expect(readFileSync(join(data, 'config.yml'), 'utf8')).toContain('  - "dist"\n');
  });

  it('the query pack: re-checked when old, with --update-queries, and kept when the download fails', async () => {
    const { run, data, codeqlCalls } = setup({ 'package.json': '{}' });
    const state = join(data, 'javascript', 'query-pack.json');
    const downloads = () =>
      codeqlCalls()
        .filter((c) => c.args[0] === 'pack')
        .map((c) => c.args);

    // installed, but never checked by scanboard
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    expect((await run()).out).toContain('  never checked for updates: downloading the latest codeql/javascript-queries');
    expect(downloads()).toEqual([['pack', 'download', 'codeql/javascript-queries']]);

    // checked 20 days ago: over codeql.packCheckDays
    writeFileSync(state, JSON.stringify({ version: '1.0.0', checkedAt: Date.now() - 20 * 86_400_000 }));
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    expect((await run()).out).toContain('  last checked 20 days ago: downloading the latest codeql/javascript-queries');

    // checked moments ago, but --update-queries
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    expect((await run(['--update-queries'])).out).toContain('  --update-queries: downloading the latest');
    expect(downloads()).toHaveLength(1);

    // offline: the installed pack, checkedAt left as it was so the next scan tries again
    const old = Date.now() - 20 * 86_400_000;
    writeFileSync(state, JSON.stringify({ version: '1.10.0', checkedAt: old }));
    fakeTools(fakeCodeql({ installed: ['javascript'], download: { status: 1 } }));
    const offline = await run();
    expect(offline.code).toBe(0);
    expect(offline.out).toContain('  ⚠ download failed (exit 1), offline? Using the installed 1.10.0; the next scan tries again');
    expect(JSON.parse(readFileSync(state, 'utf8'))).toEqual({ version: '1.10.0', checkedAt: old });
  });

  it('codeql.packCheckDays from the config', async () => {
    const { run, data } = setup({ 'package.json': '{}', 'scanboard.json': config({ codeql: { packCheckDays: 30 } }) });
    mkdirSync(join(data, 'javascript'), { recursive: true });
    writeFileSync(join(data, 'javascript', 'query-pack.json'), JSON.stringify({ checkedAt: Date.now() - 20 * 86_400_000 }));
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    expect((await run()).out).toMatch(/checked for updates 20 day\(s\) ago \(every 30 days/);
  });

  it('no pack installed and the download fails: stops with the download exit code', async () => {
    const { run, data, codeqlCalls } = setup({ 'package.json': '{}' });
    fakeTools(fakeCodeql({ download: { status: 4 } }));
    const r = await run();
    expect(r.code).toBe(4);
    expect(r.out).toContain('✖ codeql pack download exited with 4, and no pack is installed');
    expect(codeqlCalls().some((c) => c.args[0] === 'database')).toBe(false);
    expect(existsSync(join(data, 'scan.lock'))).toBe(false);
  });

  it('pack download not starting, and resolve packs answering something other than JSON: the error, exit 1', async () => {
    const { run } = setup({ 'package.json': '{}' });
    fakeTools(fakeCodeql({ resolve: 'not json', download: { status: null, error: new Error('spawn EACCES') } }));
    const r = await run();
    expect(r.code).toBe(1);
    expect(r.out).toContain('  not installed: downloading the latest codeql/javascript-queries');
    expect(r.out).toContain('✖ codeql pack download exited with spawn EACCES, and no pack is installed');
  });

  it('a database build that fails: the exit code, and no fingerprint for the broken database', async () => {
    const { run, data } = setup({ 'package.json': '{}' });
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    await run();
    const fingerprint = join(data, 'javascript', 'db.fingerprint');
    expect(existsSync(fingerprint)).toBe(true);

    fakeTools(fakeCodeql({ installed: ['javascript'], create: { status: 3 } }));
    const r = await run(['--rebuild']);
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/✖ codeql exited with 3 after /);
    expect(r.out).toContain('$ codeql database create ');
    expect(existsSync(fingerprint)).toBe(false);
    expect(r.out).not.toContain('finding(s)');
  });

  it('an analysis killed or not starting: exit 1, with the signal or the error', async () => {
    const { run } = setup({ 'package.json': '{}' });
    fakeTools(fakeCodeql({ installed: ['javascript'], analyze: { status: null, error: new Error('spawn ENOMEM') } }));
    const r = await run();
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/✖ codeql exited with spawn ENOMEM after /);
  });

  it('a scan already running: exit 2, its lock left alone', async () => {
    const { run, data, codeqlCalls } = setup({ 'package.json': '{}' });
    mkdirSync(data, { recursive: true });
    writeFileSync(join(data, 'scan.lock'), '1234\n');
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run();
    expect(r.code).toBe(2);
    expect(r.err).toMatch(
      /^Another CodeQL scan is running \(.*scan\.lock exists\)\. If none is, a scan crashed: delete the file and retry\.$/,
    );
    expect(readFileSync(join(data, 'scan.lock'), 'utf8')).toBe('1234\n');
    expect(codeqlCalls()).toEqual([]);
  });

  it('the 0.2.0 layout (one database at the top of the folder): removed', async () => {
    const { run, data } = setup({ 'package.json': '{}' });
    mkdirSync(join(data, 'db'), { recursive: true });
    for (const f of ['db.fingerprint', 'results.sarif', 'query-pack.json']) writeFileSync(join(data, f), 'old');
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run();
    expect(r.out).toContain('  removing the database of the previous layout: each language now has a folder of its own');
    for (const f of ['db', 'db.fingerprint', 'results.sarif', 'query-pack.json']) expect(existsSync(join(data, f))).toBe(false);
    expect(existsSync(join(data, 'javascript', 'results.sarif'))).toBe(true);
  });

  it('a crowded install folder: the warning, the scan goes on', async () => {
    const parent = tempDir();
    for (const n of ['Temp', 'pnpm', 'npm-cache', 'Packages', 'codeql']) mkdirSync(join(parent, n));
    const { run } = setup({ 'package.json': '{}' });
    const cli = join(parent, 'codeql', 'codeql');
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run([], { CODEQL: cli });
    expect(r.code).toBe(0);
    expect(r.out).toContain(`  ⚠ ${parent} holds 4 other entries, and CodeQL searches all of them for packs on every command`);
  });

  it('--data-dir outside the project: the output there, nothing of it in paths-ignore', async () => {
    const { run, repo } = setup({ 'package.json': '{}' });
    const outside = tempDir();
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    const r = await run(['--report', 'md'], { SCANBOARD_DATA_DIR: outside });
    expect(r.code).toBe(0);
    expect(readFileSync(join(outside, 'codeql', 'config.yml'), 'utf8')).toBe('paths-ignore:\n  - "node_modules"\n  - ".next"\n');
    expect(existsSync(join(outside, 'codeql', 'results.md'))).toBe(true);
    expect(existsSync(join(repo, '.scanboard'))).toBe(false);
  });

  it('no commit to read (git rev-parse fails): no Commit line', async () => {
    const { run, data } = setup({ 'package.json': '{}' });
    fakeTools(
      tool('git', { status: 128, stderr: 'fatal' }, (a) => a[0] === 'rev-parse' && a[1] === '--short'),
      fakeCodeql({ installed: ['javascript'] }),
    );
    await run(['--report', 'md']);
    expect(readFileSync(join(data, 'results.md'), 'utf8')).not.toContain('**Commit:**');
  });

  it('git ls-files failing: the scan stops with the error', async () => {
    const { run } = setup({ 'package.json': '{}' });
    fakeTools(
      tool('git', { status: 128, stderr: 'fatal: broken index' }, (a) => a[0] === 'ls-files'),
      fakeCodeql({ installed: ['javascript'] }),
    );
    await expect(run()).rejects.toThrow('git ls-files failed: fatal: broken index');
  });
});

describe('scanboard tool codeql: GitHub Actions workflows', () => {
  const workflow = 'on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm test\n';
  const creates = (list: Call[]) => list.filter((c) => c.args[1] === 'create').map((c) => c.args[3]);
  const withPlatform = async <T>(value: NodeJS.Platform, fn: () => Promise<T>): Promise<T> => {
    const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
    Object.defineProperty(process, 'platform', { ...platform, value });
    try {
      return await fn();
    } finally {
      Object.defineProperty(process, 'platform', platform);
    }
  };

  it('a repository with workflows: analyzed too, last, as a language of their own; their database by their files alone', async () => {
    const { repo, run, codeqlCalls, data } = setup({ 'package.json': '{}', 'src/a.ts': 'x\n', '.github/workflows/ci.yml': workflow });
    fakeTools(
      fakeCodeql({
        installed: ['javascript'],
        results: { javascript: [result('js', 'src/a.ts', 3)], actions: [result('actions', '.github/workflows/ci.yml', 6)] },
      }),
    );
    const r = await run();
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/CodeQL scan · JavaScript\/TypeScript, GitHub Actions · /);
    expect(creates(codeqlCalls())).toEqual(['--language=javascript-typescript', '--language=actions']);
    // its pack downloaded as the others' (a first scan checks each for updates); the two suites, as for the others
    expect(
      codeqlCalls()
        .filter((c) => c.args[1] === 'download')
        .map((c) => c.args[2]),
    ).toEqual(['codeql/javascript-queries', 'codeql/actions-queries']);
    const analyze = codeqlCalls().filter((c) => c.args[1] === 'analyze')[1].args;
    expect(analyze.filter((a) => a.endsWith('.qls'))).toEqual([
      'codeql/actions-queries:codeql-suites/actions-security-extended.qls',
      'codeql/actions-queries:codeql-suites/actions-code-quality.qls',
    ]);
    expect(existsSync(join(data, 'actions', 'results.sarif'))).toBe(true);
    expect(r.out).toMatch(/\[.+\] actions\/rule {2}\.github\/workflows\/ci\.yml:6/);
    expect(r.out).toContain('2 finding(s)');
    expect(r.out).not.toContain('Not analyzed');

    // a source file changed: only JavaScript's database (it reads every file); a workflow changed: both
    writeFileSync(join(repo, 'src', 'a.ts'), 'y\n');
    fakeTools(fakeCodeql({ installed: ['javascript', 'actions'] }));
    await run();
    expect(creates(codeqlCalls())).toEqual(['--language=javascript-typescript']);
    writeFileSync(join(repo, '.github', 'workflows', 'release.yaml'), workflow);
    fakeTools(fakeCodeql({ installed: ['javascript', 'actions'] }));
    await run();
    expect(creates(codeqlCalls())).toEqual(['--language=javascript-typescript', '--language=actions']);
  });

  it("no workflow there (no folder, or no .yml in it): the projects' languages alone", async () => {
    const { run, codeqlCalls } = setup({
      'package.json': '{}',
      '.github/workflows/README.md': '# none yet\n',
      '.github/dependabot.yml': 'version: 2\n',
    });
    fakeTools(fakeCodeql({ installed: ['javascript'] }));
    expect((await run()).code).toBe(0);
    expect(creates(codeqlCalls())).toEqual(['--language=javascript-typescript']);
  });

  it('only php projects, with workflows: the workflows are what it analyzes', async () => {
    const { run, codeqlCalls } = setup({
      'scanboard.json': config({ projects: [{ type: 'php', path: 'site' }] }),
      '.github/workflows/ci.yml': workflow,
    });
    fakeTools(fakeCodeql({ installed: ['actions'] }));
    const r = await run();
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/CodeQL scan · GitHub Actions · /);
    expect(creates(codeqlCalls())).toEqual(['--language=actions']);
  });

  it("a workflows database that can't be built: said, no results of theirs (nor earlier ones), the other languages' scan counts", async () => {
    const { run, codeqlCalls, data } = setup({ 'package.json': '{}', 'src/a.ts': 'x\n', '.github/workflows/ci.yml': workflow });
    const found = { javascript: [result('js', 'src/a.ts', 3)], actions: [result('actions', '.github/workflows/ci.yml', 6)] };
    fakeTools(fakeCodeql({ installed: ['javascript', 'actions'], results: found }));
    expect((await run()).out).toContain('2 finding(s)');
    const sarifFile = join(data, 'actions', 'results.sarif');
    expect(existsSync(sarifFile)).toBe(true);

    fakeTools(fakeCodeql({ installed: ['javascript', 'actions'], results: found, only: { actions: { create: { status: 2 } } } }));
    const r = await withPlatform('linux', () => run(['--rebuild', '--report', 'md']));
    expect(r.code).toBe(1); // JavaScript's finding
    expect(r.out).toMatch(/✖ codeql exited with 2 after /);
    expect(r.out).toContain('⚠ GitHub Actions not analyzed: the scan goes on without it');
    expect(r.out).not.toContain('PowerShell');
    expect(r.out).toContain('1 finding(s)');
    expect(r.out).toContain('Not analyzed (see above): GitHub Actions');
    expect(existsSync(sarifFile)).toBe(false);
    expect(existsSync(join(data, 'actions', 'db.fingerprint'))).toBe(false);
    expect(codeqlCalls().filter((c) => c.args[1] === 'analyze')).toHaveLength(1);
    expect(readFileSync(join(data, 'results.md'), 'utf8')).toContain('not analyzed (codeql exited with 2)');

    // on Windows: why it often is, and what the user can do about it
    fakeTools(fakeCodeql({ installed: ['javascript', 'actions'], only: { actions: { create: { status: 2 } } } }));
    const win = await withPlatform('win32', () => run(['--rebuild']));
    expect(win.code).toBe(0);
    expect(win.out).toMatch(/on Windows its extractor is a PowerShell script .*Unblock-File/);

    // its analysis failing, or its pack missing with no way to download it: the same
    fakeTools(fakeCodeql({ installed: ['javascript', 'actions'], only: { actions: { analyze: { status: 4 } } } }));
    expect((await run(['--rebuild'])).code).toBe(0);
    fakeTools(fakeCodeql({ installed: ['javascript'], only: { actions: { download: { status: 5 } } } }));
    const noPack = await run(['--rebuild']);
    expect(noPack.code).toBe(0);
    expect(noPack.out).toMatch(/✖ codeql pack download exited with 5, and no pack is installed after /);
    expect(noPack.out).toContain('Not analyzed (see above): GitHub Actions');
  });

  it("the workflows alone (--language actions, or no other language): their failure is the scan's", async () => {
    const { run } = setup({ 'package.json': '{}', '.github/workflows/ci.yml': workflow });
    fakeTools(fakeCodeql({ installed: ['javascript', 'actions'], only: { actions: { create: { status: 2 } } } }));
    const r = await run(['--language', 'actions']);
    expect(r.code).toBe(2);
    expect(r.out).toMatch(/✖ codeql exited with 2 after /);
    expect(r.out).not.toContain('finding(s)');
    // another language failing is the scan's failure, workflows or not
    fakeTools(fakeCodeql({ installed: ['javascript', 'actions'], only: { javascript: { create: { status: 3 } } } }));
    expect((await run(['--rebuild'])).code).toBe(3);
  });
});

describe('scanboard tool codeql --report-only', () => {
  it('the reports from the last results, no scan; md,html by default', async () => {
    const { run, data, codeqlCalls } = setup({ 'package.json': '{}', 'web.js': 'a\nb\n' });
    fakeTools(fakeCodeql({ installed: ['javascript'], results: { javascript: [result('js', 'web.js', 2)] } }));
    expect((await run()).code).toBe(1);

    fakeTools(); // no CodeQL at all: not needed
    const r = await run(['--report-only'], { CODEQL: undefined });
    expect(r.code).toBe(1);
    expect(codeqlCalls()).toEqual([]);
    expect(calls().some((c) => /^(where|which)/.test(c.cmd))).toBe(false);
    expect(r.out).toMatch(/CodeQL report · JavaScript\/TypeScript · root .* · report md,html/);
    expect(r.out).toMatch(/▶ \[1\/2\] Read SARIF results/);
    expect(r.out).toContain('  [High 8.0] js/rule  web.js:2');
    const md = readFileSync(join(data, 'results.md'), 'utf8');
    expect(md).not.toContain('**Duration:**');
    expect(md).toContain('- **JavaScript/TypeScript SARIF:** ');
    expect(existsSync(join(data, 'results.html'))).toBe(true);
  });

  it('while a scan runs: a note, the previous results', async () => {
    const { run, data } = setup({ 'package.json': '{}' });
    mkdirSync(join(data, 'javascript'), { recursive: true });
    writeFileSync(join(data, 'javascript', 'results.sarif'), sarif('js', []));
    writeFileSync(join(data, 'scan.lock'), '1\n');
    fakeTools();
    const r = await run(['--report-only', '--report', 'html']);
    expect(r.code).toBe(0);
    expect(r.out).toContain(`  note: a scan is running (${join(data, 'scan.lock')}); this report uses the previous results`);
    expect(existsSync(join(data, 'results.html'))).toBe(true);
    expect(existsSync(join(data, 'results.md'))).toBe(false);
    expect(existsSync(join(data, 'scan.lock'))).toBe(true); // not this run's to remove
  });

  it('nothing scanned yet: exit 2, run a scan first', async () => {
    const { run } = setup({ 'package.json': '{}' });
    fakeTools();
    const r = await run(['--report-only', '--report', 'md']);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/^No results yet in .*codeql: run a scan first \(scanboard tool codeql --report md\)\.$/);
  });
});
