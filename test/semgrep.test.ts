/**
 * `scanboard tool semgrep` (src/semgrep.mts), run in a temporary repository with Docker faked (test/harness.mts): the
 * docker command lines and environment, where the token comes from and that it's never printed or on a command line,
 * the files written, what's printed and the exit codes.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { calls, fakeTools, runScript, tempDir, tempRepo, tool, type Call, type Handler, type Reply } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const TOKEN = 'fake-semgrep-token-0000';

/** semgrep in `cwd`: no token, no --data-dir unless the test sets them. */
const semgrep = (cwd: string, argv: string[] = [], env: Record<string, string | undefined> = {}) =>
  runScript('semgrep', { cwd, argv, env: { SEMGREP_APP_TOKEN: undefined, SCANBOARD_DATA_DIR: undefined, ...env } });

/** The image is missing: `docker image inspect` fails. */
const noImage = tool('docker', { status: 1, stderr: 'Error response from daemon: No such image\n' }, (a) => a[0] === 'image');

/** The folder `docker run` mounts at /out. */
const outOf = (args: string[]) => /^type=bind,source=(.*),target=\/out$/.exec(args.find((a) => a.endsWith(',target=/out')) ?? '')?.[1];

/** The image as every docker command must name it: a release, pinned by digest. */
const PINNED = /^semgrep\/semgrep:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$/;

/** Docker up, the pinned image there, `semgrep scan` writing this JSON (or answering `reply`). */
const docker = (raw: object | undefined, reply: Reply = {}, ...more: Handler[]): Handler[] => [
  ...more,
  tool('docker', { stdout: '28.3.0' }, (a) => a[0] === 'version'),
  tool('docker', { stdout: 'sha256:6b9720fe4840\n' }, (a) => a[0] === 'image'),
  tool('docker', { stdout: 'docker.io/semgrep/semgrep@sha256:6b9720fe4840\n' }, (a) => a[0] === 'pull'),
  tool(
    'docker',
    (call) => ({
      ...reply,
      effect: () => {
        const out = outOf(call.args)!;
        if (raw) writeFileSync(join(out, 'semgrep.json'), JSON.stringify(raw));
        if (raw) writeFileSync(join(out, 'results.sarif'), '{"version":"2.1.0","runs":[]}');
      },
    }),
    (a) => a[0] === 'run',
  ),
];

const runCall = (): Call => calls().find((c) => c.cmd === 'docker' && c.args[0] === 'run')!;
const clean = { version: '1.130.0', results: [], errors: [], paths: { scanned: ['a.js', 'b.js'] } };
const key = (rule: string, path: string, code: string) =>
  createHash('sha256').update(`${rule}\0${path}\0${code}`).digest('hex').slice(0, 16);

describe('scanboard tool semgrep', () => {
  it('a clean scan: the docker command, nothing signed in, results.json, exit 0', async () => {
    const repo = tempRepo({ 'package.json': '{}', 'pyproject.toml': '[project]\nname = "x"\n' });
    fakeTools(...docker(clean));
    const r = await semgrep(repo);
    expect(r.code).toBe(0);

    const out = join(repo, '.scanboard', 'semgrep');
    const run = runCall();
    expect(run.args).toEqual([
      'run',
      '--rm',
      '--mount',
      `type=bind,source=${repo},target=/src,readonly`,
      '--mount',
      `type=bind,source=${out},target=/out`,
      expect.stringMatching(PINNED),
      'semgrep',
      'scan',
      // the defaults, and p/python for the python project found
      ...['p/default', 'p/security-audit', 'p/owasp-top-ten', 'p/dockerfile', 'p/python'].flatMap((c) => ['--config', c]),
      '--metrics=off',
      '--disable-version-check',
      '--json-output=/out/semgrep.json',
      '--sarif-output=/out/results.sarif',
      '--quiet',
    ]);
    expect(run.cwd).toBe(repo);
    expect(run.env?.SEMGREP_APP_TOKEN).toBeUndefined();
    // the image is there: inspected, never pulled again
    expect(
      calls()
        .filter((c) => c.cmd === 'docker')
        .map((c) => c.args[0]),
    ).toEqual(['version', 'image', 'run']);
    expect(calls().find((c) => c.args[0] === 'image')!.args).toEqual([
      'image',
      'inspect',
      expect.stringMatching(PINNED),
      '--format',
      '{{.Id}}',
    ]);

    const results = JSON.parse(readFileSync(join(out, 'results.json'), 'utf8'));
    expect(results).toEqual({
      semgrep: '1.130.0',
      configs: ['p/default', 'p/security-audit', 'p/owasp-top-ten', 'p/dockerfile', 'p/python'],
      signedIn: false,
      scanned: 2,
      proOnlyRules: [],
      errorFiles: 0,
      results: [],
    });
    expect(r.out).toMatch(/Semgrep scan · p\/default .* p\/python · not signed in/);
    expect(r.out).toMatch(/there \(pinned by digest\)/);
    expect(r.out).toMatch(/\n0 finding\(s\) in 2 files\n/);
    expect(r.out).not.toMatch(/not fully analyzed|Pro engine/);
    expect(r.out).toContain(join(out, 'results.json'));
    expect(r.out).toContain(`${join(out, 'results.sarif')}   (a SARIF viewer shows the code)`);
    expect(r.out).toMatch(
      /▶ \[1\/3\] Image semgrep\/semgrep:\d+\.\d+\.\d+\n[\s\S]*▶ \[2\/3\] Scan[\s\S]*▶ \[3\/3\] Read results[\s\S]*Done in/,
    );
  });

  it('findings, signed in from the environment: the token by name only, never printed; exit 1', async () => {
    const repo = tempRepo({
      'src/app.js': 'const a = 1;\n  eval(input);  \n  run(x);\nmore\n',
    });
    const raw = {
      version: '1.130.0',
      paths: { scanned: ['src/app.js'] },
      results: [
        {
          check_id: 'javascript.lang.security.eval',
          path: 'src/app.js',
          start: { line: 2 },
          end: { line: 3 },
          extra: {
            message: 'Eval of user input. It runs any code.',
            severity: 'ERROR',
            fix: 'JSON.parse(input)',
            metadata: {
              cwe: 'CWE-95: Eval Injection',
              owasp: ['A03:2021 - Injection'],
              confidence: 'HIGH',
              likelihood: 'MEDIUM',
              impact: 'HIGH',
              shortlink: 'https://sg.run/eval',
              'display-name': 'Eval',
            },
          },
        },
        {
          // a file that's gone: the key from the line number
          check_id: 'generic.secrets.key',
          path: 'gone.txt',
          start: { line: 7 },
          end: { line: 7 },
          extra: { message: 'A key', severity: 'WARNING', metadata: { source: 'https://semgrep.dev/r/key' } },
        },
        { check_id: 'x.no-meta', path: 'src/app.js', start: { line: 4 }, end: { line: 4 }, extra: { message: 'Plain', severity: 'INFO' } },
      ],
      errors: [
        { rule_id: 'pro.rule.b', path: 'a.js', message: 'This rule is only supported in the Pro engine' },
        { rule_id: 'pro.rule.a', path: 'b.js', message: 'This rule is only supported in the Pro engine' },
        { rule_id: 'pro.rule.a', path: 'c.js', message: 'This rule is only supported in the Pro engine' },
        { path: 'src/big.min.js', message: 'Timeout' },
        { path: 'src/big.min.js', message: 'Timeout again' },
        { message: 'Syntax error somewhere' },
        {},
      ],
    };
    fakeTools(...docker(raw));
    const r = await semgrep(repo, [], { SEMGREP_APP_TOKEN: TOKEN });
    expect(r.code).toBe(1);

    const run = runCall();
    const e = run.args.indexOf('-e');
    expect(run.args.slice(e, e + 3)).toEqual(['-e', 'SEMGREP_APP_TOKEN', expect.stringMatching(PINNED)]);
    expect(run.env?.SEMGREP_APP_TOKEN).toBe(TOKEN);
    for (const c of calls()) expect(c.args.join(' ')).not.toContain(TOKEN);
    expect(r.out + r.err).not.toContain(TOKEN);
    expect(r.out).toMatch(/signed in \(SEMGREP_APP_TOKEN\)/);

    const out = join(repo, '.scanboard', 'semgrep');
    const results = JSON.parse(readFileSync(join(out, 'results.json'), 'utf8'));
    expect(results.signedIn).toBe(true);
    expect(results.proOnlyRules).toEqual(['pro.rule.a', 'pro.rule.b']);
    expect(results.errorFiles).toBe(3); // src/big.min.js, the message without a path, '?'
    expect(results.results).toEqual([
      {
        rule: 'javascript.lang.security.eval',
        severity: 'ERROR',
        title: 'Eval',
        message: 'Eval of user input. It runs any code.',
        file: 'src/app.js',
        line: 2,
        key: key('javascript.lang.security.eval', 'src/app.js', 'eval(input);\nrun(x);'),
        cwe: ['CWE-95: Eval Injection'],
        owasp: ['A03:2021 - Injection'],
        confidence: 'HIGH',
        likelihood: 'MEDIUM',
        impact: 'HIGH',
        url: 'https://sg.run/eval',
        autofix: true,
      },
      {
        rule: 'generic.secrets.key',
        severity: 'WARNING',
        message: 'A key',
        file: 'gone.txt',
        line: 7,
        key: key('generic.secrets.key', 'gone.txt', 'line 7'),
        cwe: [],
        owasp: [],
        url: 'https://semgrep.dev/r/key',
        autofix: false,
      },
      expect.objectContaining({ rule: 'x.no-meta', key: key('x.no-meta', 'src/app.js', 'more'), cwe: [] }),
    ]);
    // the matched code itself stays out of results.json
    expect(readFileSync(join(out, 'results.json'), 'utf8')).not.toContain('eval(input)');

    expect(r.out).toMatch(/3 finding\(s\) in 1 files · 3 file\(s\) not fully analyzed \(see semgrep\.json\)/);
    expect(r.out).toMatch(/Not run, they need the Semgrep Pro engine: pro\.rule\.a, pro\.rule\.b/);
    // the first sentence of each message
    expect(r.out).toContain('  [ERROR] javascript.lang.security.eval\n    src/app.js:2  Eval of user input.\n');
    expect(r.out).not.toContain('It runs any code');
    expect(r.out).toContain('  [WARNING] generic.secrets.key\n    gone.txt:7  A key');
  });

  it('a Semgrep JSON without version, paths or errors: "?", 0 files', async () => {
    const repo = tempRepo({});
    fakeTools(...docker({ results: [] }));
    const r = await semgrep(repo);
    expect(r.code).toBe(0);
    const results = JSON.parse(readFileSync(join(repo, '.scanboard', 'semgrep', 'results.json'), 'utf8'));
    expect(results).toMatchObject({ semgrep: '?', scanned: 0, errorFiles: 0, proOnlyRules: [] });
  });

  describe('the token from .env.local or .env', () => {
    const tokenFrom = async (files: Record<string, string>) => {
      const repo = tempRepo(files);
      fakeTools(...docker(clean));
      const r = await semgrep(repo);
      expect(r.code).toBe(0);
      const tok = runCall().env?.SEMGREP_APP_TOKEN;
      // never printed, never on a command line
      if (tok) {
        expect(r.out + r.err).not.toContain(tok);
        for (const c of calls()) expect(c.args.join(' ')).not.toContain(tok);
        expect(runCall().args).toContain('SEMGREP_APP_TOKEN');
        expect(r.out).toMatch(/signed in \(SEMGREP_APP_TOKEN\)/);
      } else {
        expect(runCall().args).not.toContain('-e');
        expect(r.out).toMatch(/not signed in/);
      }
      return tok;
    };

    it('.env.local first, quoted; only that variable', async () => {
      expect(
        await tokenFrom({
          '.env.local': `OTHER=1\nSEMGREP_APP_TOKEN="${TOKEN}-local"\n`,
          '.env': `SEMGREP_APP_TOKEN=${TOKEN}-env\n`,
        }),
      ).toBe(`${TOKEN}-local`);
      expect(runCall().env?.OTHER).toBeUndefined();
    });

    it('.env, with export, single quotes, CRLF', async () => {
      expect(await tokenFrom({ '.env': `A=b\r\n  export SEMGREP_APP_TOKEN='${TOKEN}'\r\nC=d\r\n` })).toBe(TOKEN);
    });

    it('an unquoted value with a comment after it', async () => {
      expect(await tokenFrom({ '.env': `SEMGREP_APP_TOKEN=${TOKEN}   # from semgrep.dev\n` })).toBe(TOKEN);
    });

    it('empty in .env.local: the one in .env', async () => {
      expect(await tokenFrom({ '.env.local': 'SEMGREP_APP_TOKEN=\n', '.env': `SEMGREP_APP_TOKEN=${TOKEN}\n` })).toBe(TOKEN);
    });

    it('none anywhere: not signed in', async () => {
      expect(await tokenFrom({ '.env.local': 'OTHER=1\n', '.env': 'SEMGREP_APP_TOKEN=""\n' })).toBeUndefined();
    });

    it('the environment wins over the files', async () => {
      const repo = tempRepo({ '.env.local': 'SEMGREP_APP_TOKEN=fake-from-file\n' });
      fakeTools(...docker(clean));
      await semgrep(repo, [], { SEMGREP_APP_TOKEN: TOKEN });
      expect(runCall().env?.SEMGREP_APP_TOKEN).toBe(TOKEN);
    });
  });

  it('a repository with GitHub Actions workflows: p/github-actions too', async () => {
    const repo = tempRepo({ 'package.json': '{}', '.github/workflows/ci.yml': 'on: push\n' });
    fakeTools(...docker(clean));
    const r = await semgrep(repo);
    expect(r.code).toBe(0);
    const args = runCall().args;
    expect(args.filter((_, i) => args[i - 1] === '--config')).toEqual([
      'p/default',
      'p/security-audit',
      'p/owasp-top-ten',
      'p/dockerfile',
      'p/github-actions',
    ]);
    expect(r.out).toMatch(/Semgrep scan · p\/default p\/security-audit p\/owasp-top-ten p\/dockerfile p\/github-actions · /);
  });

  it('--config, repeated: those rulesets instead of the configured ones', async () => {
    const repo = tempRepo({ 'scanboard.json': JSON.stringify({ semgrep: { configs: ['p/configured'] } }) });
    fakeTools(...docker(clean));
    const r = await semgrep(repo, ['--config', 'p/javascript', '--config=p/r2c-ci']);
    expect(r.code).toBe(0);
    const args = runCall().args;
    expect(args.filter((_, i) => args[i - 1] === '--config')).toEqual(['p/javascript', 'p/r2c-ci']);
    expect(JSON.parse(readFileSync(join(repo, '.scanboard', 'semgrep', 'results.json'), 'utf8')).configs).toEqual([
      'p/javascript',
      'p/r2c-ci',
    ]);
  });

  it('semgrep.configs in scanboard.json, and the output under --data-dir', async () => {
    const repo = tempRepo({ 'scanboard.json': JSON.stringify({ semgrep: { configs: ['p/configured', 'p/other'] } }) });
    const data = tempDir();
    fakeTools(...docker(clean));
    const r = await semgrep(repo, [], { SCANBOARD_DATA_DIR: data });
    expect(r.code).toBe(0);
    const args = runCall().args;
    expect(args.filter((_, i) => args[i - 1] === '--config')).toEqual(['p/configured', 'p/other']);
    expect(outOf(args)).toBe(join(data, 'semgrep'));
    expect(existsSync(join(data, 'semgrep', 'results.json'))).toBe(true);
    expect(existsSync(join(repo, '.scanboard'))).toBe(false);
  });

  it('--help: the usage with the configured rulesets, exit 0, nothing started', async () => {
    const repo = tempRepo({});
    fakeTools(...docker(clean));
    const r = await semgrep(repo, ['-h']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/^Usage: scanboard tool semgrep/);
    expect(r.out).toMatch(/configured: p\/default p\/security-audit p\/owasp-top-ten p\/dockerfile/);
    expect(calls().filter((c) => c.cmd === 'docker')).toEqual([]);
  });

  it('usage errors: an unknown option, a ruleset that is not p/<name>: exit 2', async () => {
    const repo = tempRepo({});
    fakeTools(...docker(clean));
    const unknown = await semgrep(repo, ['--rules', 'x']);
    expect(unknown.code).toBe(2);
    expect(unknown.err).toMatch(/Unknown option '--rules'[\s\S]*Usage: scanboard tool semgrep/);

    for (const bad of ['./rules.yml', 'p/../etc', '--help', 'r/javascript.lang', 'p/x y']) {
      const r = await semgrep(repo, ['--config', 'p/ok', `--config=${bad}`]);
      expect(r.code).toBe(2);
      expect(r.err).toContain(`Not a registry ruleset: "${bad}"`);
    }
    expect(calls().filter((c) => c.cmd === 'docker')).toEqual([]);
  });

  it('a broken scanboard.json: exit 2 before anything runs', async () => {
    const repo = tempRepo({ 'scanboard.json': '{ nope' });
    fakeTools(...docker(clean));
    const r = await semgrep(repo);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/scanboard.json is not valid JSON/);
    expect(calls().filter((c) => c.cmd === 'docker')).toEqual([]);
  });

  it('Docker not running: exit 2, no pull, no scan', async () => {
    const repo = tempRepo({});
    fakeTools(tool('docker', { status: 1, stderr: 'Cannot connect to the Docker daemon' }));
    const r = await semgrep(repo);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/Docker is not running: Semgrep runs in a container \(semgrep\/semgrep\)/);
    expect(
      calls()
        .filter((c) => c.cmd === 'docker')
        .map((c) => c.args[0]),
    ).toEqual(['version']);
  });

  it('the image is missing: pulled once, by its digest, then the scan', async () => {
    const repo = tempRepo({});
    fakeTools(...docker(clean, {}, noImage));
    const r = await semgrep(repo);
    expect(r.code).toBe(0);
    expect(
      calls()
        .filter((c) => c.cmd === 'docker')
        .map((c) => c.args[0]),
    ).toEqual(['version', 'image', 'pull', 'run']);
    expect(calls().find((c) => c.args[0] === 'pull')!.args).toEqual(['pull', '--quiet', expect.stringMatching(PINNED)]);
    expect(r.out).toMatch(/pulling \(once: it's pinned by digest\)/);
  });

  it('the image is missing and the pull fails: exit 3, no scan with another image', async () => {
    const repo = tempRepo({});
    fakeTools(
      ...docker(
        clean,
        {},
        noImage,
        tool('docker', { status: 1, stderr: 'dial tcp: no such host\n' }, (a) => a[0] === 'pull'),
      ),
    );
    const r = await semgrep(repo);
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/✖ couldn't pull semgrep\/semgrep:\S+@sha256:[0-9a-f]{64}: dial tcp: no such host/);
    expect(calls().some((c) => c.cmd === 'docker' && c.args[0] === 'run')).toBe(false);
    expect(existsSync(join(repo, '.scanboard', 'semgrep', 'results.json'))).toBe(false);
  });

  it('Semgrep fails: exit 3, and the previous results are gone', async () => {
    const repo = tempRepo({});
    const out = join(repo, '.scanboard', 'semgrep');
    const stale = () => {
      mkdirSync(out, { recursive: true });
      for (const f of ['results.json', 'results.sarif', 'semgrep.json']) writeFileSync(join(out, f), '{"old":true}');
    };
    stale();
    fakeTools(...docker(undefined, { status: 7 }));
    const r = await semgrep(repo);
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/✖ semgrep exited with 7 after/);
    for (const f of ['results.json', 'results.sarif', 'semgrep.json']) expect(existsSync(join(out, f))).toBe(false);

    // one that couldn't start: its error
    stale();
    fakeTools(...docker(undefined, { status: null, error: new Error('spawn docker EACCES') }));
    const r2 = await semgrep(repo);
    expect(r2.code).toBe(3);
    expect(r2.out).toMatch(/✖ semgrep exited with spawn docker EACCES after/);
    expect(existsSync(join(out, 'results.json'))).toBe(false);
  });

  it('Semgrep exits 0 but writes no JSON: failed (3), not findings (1)', async () => {
    const repo = tempRepo({});
    fakeTools(...docker(undefined));
    const r = await semgrep(repo);
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/✖ semgrep wrote no .*semgrep\.json/);
  });
});
