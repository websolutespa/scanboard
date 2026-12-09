/**
 * The `scanboard` command (src/cli.mts): which script each command runs, with which arguments, folder and
 * SCANBOARD_DATA_DIR (the scripts themselves replaced by stand-ins that record that), --data-dir taken out of the
 * arguments, `tool` starting a scanner in its own node process (faked), --version. And the step logging the long
 * scanners share (src/cli-steps.mts).
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createSteps, fmt } from '../src/cli-steps.mjs';
import { calls, fakeTools, runScript, tempDir, tempRepo, tool } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const SCRIPTS = ['init', 'doctor', 'sbom-run', 'run'] as const;
type Script = (typeof SCRIPTS)[number];

/** What a stand-in script saw when cli.mts imported it. */
interface Seen {
  script: Script;
  argv: string[];
  cwd: string;
  dataDir: string | undefined;
}
let seen: Seen[] = [];

beforeEach(() => {
  seen = [];
  for (const script of SCRIPTS)
    vi.doMock(`../src/${script}.mts`, () => {
      seen.push({ script, argv: process.argv.slice(2), cwd: process.cwd(), dataDir: process.env.SCANBOARD_DATA_DIR });
      return {};
    });
});
afterEach(() => {
  for (const script of SCRIPTS) vi.doUnmock(`../src/${script}.mts`);
});

/** scanboard <argv…> in `cwd`, SCANBOARD_DATA_DIR unset unless given. */
const cli = (cwd: string, argv: string[], env: Record<string, string | undefined> = {}) =>
  runScript('cli', { cwd, argv, env: { SCANBOARD_DATA_DIR: undefined, ...env } });

describe('scanboard: the command each runs', () => {
  it('no command: the checks (run), from the repository root, every argument handed on', async () => {
    const repo = tempRepo({ 'web/package.json': '{}' });
    fakeTools();
    const r = await cli(join(repo, 'web'), ['audit', '--fail-on', 'high']);
    expect(r.code).toBeUndefined();
    expect(seen).toEqual([{ script: 'run', argv: ['audit', '--fail-on', 'high'], cwd: repo, dataDir: undefined }]);
  });

  it('no argument at all: run', async () => {
    const repo = tempRepo();
    fakeTools();
    await cli(repo, []);
    expect(seen.map((s) => [s.script, s.argv])).toEqual([['run', []]]);
  });

  it('doctor: doctor, in the folder it was started in', async () => {
    const repo = tempRepo({ 'web/package.json': '{}' });
    fakeTools();
    await cli(join(repo, 'web'), ['doctor']);
    expect(seen).toEqual([{ script: 'doctor', argv: ['doctor'], cwd: join(repo, 'web'), dataDir: undefined }]);
  });

  it('sbom: sbom-run, from the repository root', async () => {
    const repo = tempRepo({ 'web/package.json': '{}' });
    fakeTools();
    await cli(join(repo, 'web'), ['sbom', '--out', 'boms']);
    expect(seen).toEqual([{ script: 'sbom-run', argv: ['sbom', '--out', 'boms'], cwd: repo, dataDir: undefined }]);
  });

  it('init: init, with its own --data-dir left in its arguments and no SCANBOARD_DATA_DIR', async () => {
    const repo = tempRepo();
    fakeTools();
    await cli(repo, ['init', '--data-dir', 'out', '--skill']);
    expect(seen).toEqual([{ script: 'init', argv: ['init', '--data-dir', 'out', '--skill'], cwd: repo, dataDir: undefined }]);
  });

  it('only one script imported per command', async () => {
    const repo = tempRepo();
    fakeTools();
    for (const command of ['doctor', 'sbom', 'init', 'secrets']) await cli(repo, [command]);
    expect(seen.map((s) => s.script)).toEqual(['doctor', 'sbom-run', 'init', 'run']);
  });
});

describe('scanboard: --data-dir', () => {
  it('--data-dir <folder>: taken out of the arguments, handed on absolute (from the starting folder)', async () => {
    const repo = tempRepo({ 'web/package.json': '{}' });
    const start = join(repo, 'web');
    fakeTools();
    await cli(start, ['audit', '--data-dir', 'out', '--fail-on', 'high']);
    expect(seen).toEqual([{ script: 'run', argv: ['audit', '--fail-on', 'high'], cwd: repo, dataDir: join(start, 'out') }]);
  });

  it('--data-dir=<folder>, first on the line, before doctor and sbom', async () => {
    const repo = tempRepo();
    const out = tempDir();
    fakeTools();
    await cli(repo, ['--data-dir=../x', 'doctor']);
    expect(seen.pop()).toEqual({ script: 'doctor', argv: ['doctor'], cwd: repo, dataDir: resolve(repo, '../x') });
    await cli(repo, ['sbom', `--data-dir=${out}`]);
    expect(seen.pop()).toEqual({ script: 'sbom-run', argv: ['sbom'], cwd: repo, dataDir: out });
  });

  it('given twice: both taken out, the last one wins', async () => {
    const repo = tempRepo();
    fakeTools();
    await cli(repo, ['--data-dir', 'a', 'eol', '--data-dir=b']);
    expect(seen).toEqual([{ script: 'run', argv: ['eol'], cwd: repo, dataDir: join(repo, 'b') }]);
  });

  it.each([[['--data-dir']], [['audit', '--data-dir']], [['--data-dir', '--build']], [['--data-dir=']]])(
    '%j: no folder, exit 2, nothing run',
    async (argv) => {
      const repo = tempRepo();
      fakeTools();
      const r = await cli(repo, argv);
      expect(r.code).toBe(2);
      expect(r.err).toBe('--data-dir needs a folder: --data-dir <folder>');
      expect(seen).toEqual([]);
    },
  );

  it('--data-dirs (another option): left alone', async () => {
    const repo = tempRepo();
    fakeTools();
    await cli(repo, ['--data-dirs', 'x']);
    expect(seen).toEqual([{ script: 'run', argv: ['--data-dirs', 'x'], cwd: repo, dataDir: undefined }]);
  });
});

describe('scanboard: --tmp', () => {
  /** the system's temporary folder, as os.tmpdir() finds it: TEMP/TMP on Windows, TMPDIR elsewhere */
  const tmpEnv = (tmp: string) => ({ TEMP: tmp, TMP: tmp, TMPDIR: tmp });
  /** the 6 hex digits of a project's full path (lower case on Windows) */
  const hashOf = (root: string) =>
    createHash('sha256')
      .update(process.platform === 'win32' ? root.toLowerCase() : root)
      .digest('hex')
      .slice(0, 6);

  it('<temp>/scanboard/<project folder name>-<6 hex>: the root, from a subfolder too, wherever on the line', async () => {
    const repo = tempRepo({ 'web/package.json': '{}' });
    const tmp = tempDir();
    const expected = join(tmp, 'scanboard', `${basename(repo)}-${hashOf(repo)}`);
    fakeTools();
    await cli(join(repo, 'web'), ['--tmp', '--open'], tmpEnv(tmp));
    expect(seen.pop()).toEqual({ script: 'run', argv: ['--open'], cwd: repo, dataDir: expected });
    await cli(join(repo, 'web'), ['doctor', '--tmp'], tmpEnv(tmp));
    expect(seen.pop()).toEqual({ script: 'doctor', argv: ['doctor'], cwd: join(repo, 'web'), dataDir: expected });
    await cli(repo, ['sbom', '--tmp'], tmpEnv(tmp));
    expect(seen.pop()).toMatchObject({ script: 'sbom-run', argv: ['sbom'], dataDir: expected });
  });

  it('with --data-dir: exit 2, nothing run', async () => {
    const repo = tempRepo();
    fakeTools();
    const r = await cli(repo, ['--tmp', '--data-dir', 'out']);
    expect(r.code).toBe(2);
    expect(r.err).toBe('--tmp is a --data-dir (in the temporary folder): give one of them');
    expect(seen).toEqual([]);
  });

  it('init: left to init (which has no --tmp)', async () => {
    const repo = tempRepo();
    fakeTools();
    await cli(repo, ['init', '--tmp']);
    expect(seen).toEqual([{ script: 'init', argv: ['init', '--tmp'], cwd: repo, dataDir: undefined }]);
  });
});

describe('scanboard: --version and tool', () => {
  it.each(['--version', '-v'])('%s: the package version, nothing run', async (flag) => {
    const version = (JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')) as { version: string }).version;
    const repo = tempRepo();
    fakeTools();
    const r = await cli(repo, [flag]);
    expect(r.code).toBeUndefined();
    expect(r.out).toBe(version);
    expect(seen).toEqual([]);
  });

  it.each([[['audit', '-v']], [['doctor', '--version']], [['--tmp', '--version']], [['tool', 'codeql', '-v']]])(
    '%j: anywhere on the line, the version, nothing run',
    async (argv) => {
      const repo = tempRepo();
      fakeTools();
      const r = await cli(repo, argv);
      expect(r.out).toMatch(/^\d+\.\d+\.\d+/);
      expect(seen).toEqual([]);
      expect(calls().filter((c) => c.cmd === process.execPath)).toEqual([]);
    },
  );

  it('tool <scanner>: node starts it from the root with its options, its exit code passed on', async () => {
    const repo = tempRepo({ 'web/package.json': '{}' });
    fakeTools(tool('node', { status: 3 }));
    const r = await cli(join(repo, 'web'), ['tool', 'gitleaks', '--help', '--data-dir', 'out']);
    expect(r.code).toBe(3);
    const node = calls().filter((c) => c.cmd === process.execPath);
    expect(node).toHaveLength(1);
    // from the sources here: through tsx
    expect(node[0].args).toEqual(['--import', 'tsx', join(import.meta.dirname, '..', 'src', 'gitleaks.mts'), '--help']);
    expect(node[0].cwd).toBe(repo);
    expect(seen).toEqual([]);
  });

  it('tool <scanner>: SCANBOARD_DATA_DIR set for the process it starts', async () => {
    const repo = tempRepo();
    let dataDir: string | undefined;
    fakeTools(tool('node', () => ((dataDir = process.env.SCANBOARD_DATA_DIR), { status: 0 })));
    const r = await cli(repo, ['--data-dir', 'out', 'tool', 'semgrep']);
    expect(r.code).toBe(0);
    expect(dataDir).toBe(join(repo, 'out'));
  });

  it('tool <scanner> that does not start: exit 1', async () => {
    const repo = tempRepo();
    fakeTools(); // node: not found, no status
    const r = await cli(repo, ['tool', 'codeql']);
    expect(r.code).toBe(1);
  });

  it.each([[['tool']], [['tool', 'trivy']]])('%j: the usage, exit 2, nothing started', async (argv) => {
    const repo = tempRepo();
    fakeTools();
    const r = await cli(repo, argv);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/^Usage: scanboard tool <gitleaks\|semgrep\|codeql\|sonarqube> \[options\]/);
    expect(calls().filter((c) => c.cmd === process.execPath)).toEqual([]);
  });
});

describe('cli-steps: fmt', () => {
  it.each([
    [0, '0ms'],
    [849.6, '850ms'],
    [999.4, '999ms'],
    [1000, '1.0s'],
    [12_345, '12.3s'],
    [59_949, '59.9s'],
    [59_950, '1m 0s'],
    [119_600, '2m 0s'],
    [245_000, '4m 5s'],
    [3_600_000, '60m 0s'],
  ])('%d ms: %s', (ms, text) => expect(fmt(ms)).toBe(text));
});

describe('cli-steps: createSteps', () => {
  afterEach(() => vi.restoreAllMocks());

  it('each step numbered, timed, its result returned; every line with the clock and the time since start', () => {
    let now = 1000;
    vi.spyOn(performance, 'now').mockImplementation(() => now);
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((l: string) => void lines.push(l));

    const { log, step, elapsed } = createSteps(2);
    now = 1500;
    log('starting');
    const result = step('download', () => {
      now += 12_345;
      return 42;
    });
    expect(result).toBe(42);
    step('analyze', () => (now += 125_000));
    expect(elapsed()).toBe(500 + 12_345 + 125_000);

    const time = /^\[\d{2}:\d{2}:\d{2} \+/;
    expect(lines.every((l) => time.test(l))).toBe(true);
    expect(lines.map((l) => l.replace(time, '['))).toEqual([
      '[500ms] starting',
      '[500ms] ▶ [1/2] download',
      '[12.8s] ✔ [1/2] download (12.3s)',
      '[12.8s] ▶ [2/2] analyze',
      '[2m 18s] ✔ [2/2] analyze (2m 5s)',
    ]);
  });

  it('a step that throws: the error passed on, no ✔ line', () => {
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((l: string) => void lines.push(l));
    const { step } = createSteps(1);
    expect(() =>
      step('fails', () => {
        throw new Error('boom');
      }),
    ).toThrow('boom');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/▶ \[1\/1\] fails$/);
  });
});
