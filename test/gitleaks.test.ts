/**
 * `scanboard tool gitleaks` (src/gitleaks.mts), run in a temporary repository with gitleaks and docker faked
 * (test/harness.mts): the gitleaks config it hands over in GITLEAKS_CONFIG_TOML (default rules, own-secret rules from
 * the env files, the allowlists of each scan), the image export, the reports it writes and its exit codes.
 *
 * Every secret value here is an obviously fake one.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { calls, fakeTools, runScript, tempDir, tempRepo, tool, type Call, type Handler } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

type Scan = 'history' | 'tree' | 'image';

interface Leak {
  RuleID: string;
  Description: string;
  File: string;
  StartLine: number;
  Commit?: string;
  Fingerprint: string;
}

/** The value after a flag in a call's arguments. */
const flag = (args: string[], name: string) => args[args.indexOf(name) + 1];

const isScan = (a: string[]) => a[0] !== 'version';
/** Which scan a gitleaks call is: the name of the report it writes. */
const scanOf = (call: Call) => basename(flag(call.args, '-r'), '.json') as Scan;

/**
 * gitleaks: `version` answers, a scan writes its JSON report (these leaks, or none) where -r says and exits with the
 * leak exit code when it found any, as the real one does.
 */
const gitleaks = (leaks: Partial<Record<Scan, Leak[]>> = {}): Handler[] => [
  tool('gitleaks', { stdout: '8.30.1\n' }, (a) => a[0] === 'version'),
  tool(
    'gitleaks',
    (call) => ({
      status: leaks[scanOf(call)]?.length ? 3 : 0,
      effect: () => {
        const report = join(call.cwd!, flag(call.args, '-r'));
        mkdirSync(dirname(report), { recursive: true });
        writeFileSync(report, JSON.stringify(leaks[scanOf(call)] ?? []));
      },
    }),
    isScan,
  ),
];

/** docker with `image` there: inspect answers, create gives a container, export writes the tar, rm removes it. */
const docker = (image: string, o: { create?: number; export?: number } = {}): Handler[] => [
  tool('docker', { status: 0 }, (a) => a[0] === 'image' && a[1] === 'inspect' && a[2] === image),
  tool('docker', { status: 1 }, (a) => a[0] === 'image' && a[1] === 'inspect'),
  tool('docker', { status: o.create ?? 0, stdout: 'c0ffee\n', stderr: o.create ? 'no space left' : '' }, (a) => a[0] === 'create'),
  tool(
    'docker',
    (call) => ({
      status: o.export ?? 0,
      stderr: o.export ? 'export broke' : '',
      effect: () => writeFileSync(join(call.cwd!, call.args[3]), 'not really a tar'),
    }),
    (a) => a[0] === 'export',
  ),
  tool('docker', {}, (a) => a[0] === 'rm'),
];

/** The gitleaks scans started, in order. */
const scans = () => calls().filter((c) => basename(c.cmd).startsWith('gitleaks') && isScan(c.args));
const scanCall = (scan: Scan) => scans().find((c) => scanOf(c) === scan)!;
const dockerCalls = () => calls().filter((c) => basename(c.cmd).startsWith('docker'));

interface Config {
  head: string;
  rules: { id: string; description: string; regex: string }[];
  allowlists: { description: string; targetRules?: string[]; paths: string[] }[];
}

/** The TOML gitleaks.mts writes, read back: [extend], [[rules]] and [[allowlists]] blocks of `key = value` lines. */
function parseToml(toml: string): Config {
  const config: Config = { head: '', rules: [], allowlists: [] };
  for (const block of toml.split('\n\n').filter((b) => b.trim())) {
    const [header, ...lines] = block.trim().split('\n');
    const kv: Record<string, string> = {};
    for (const l of lines) {
      const i = l.indexOf(' = ');
      kv[l.slice(0, i)] = l.slice(i + 3);
    }
    if (header === '[extend]') config.head = block.trim();
    else if (header === '[[rules]]')
      config.rules.push({ id: JSON.parse(kv.id), description: JSON.parse(kv.description), regex: kv.regex.slice(3, -3) });
    else if (header === '[[allowlists]]')
      config.allowlists.push({
        description: JSON.parse(kv.description),
        ...(kv.targetRules ? { targetRules: JSON.parse(kv.targetRules) as string[] } : {}),
        paths: [...kv.paths.matchAll(/'''(.*?)'''/g)].map((m) => m[1]),
      });
    else throw new Error(`unexpected block ${header}`);
  }
  return config;
}

/** The config a scan was given, parsed. */
const configOf = (scan: Scan) => parseToml(scanCall(scan).env!.GITLEAKS_CONFIG_TOML!);

/** The descriptions of the allowlists that skip this path (as gitleaks reports it), their regexes run by JS. */
const skippedBy = (c: Config, path: string) =>
  c.allowlists.filter((a) => a.paths.some((p) => new RegExp(p).test(path))).map((a) => a.description);

/** gitleaks in `cwd`, as `scanboard tool gitleaks <argv>` runs it, the data folder where the config says. */
const run = (cwd: string, argv: string[] = [], env: Record<string, string | undefined> = {}) =>
  runScript('gitleaks', { cwd, argv, env: { SCANBOARD_DATA_DIR: undefined, GITLEAKS_CONFIG: undefined, ...env } });

const report = (repo: string, data = join(repo, '.scanboard')) => readFileSync(join(data, 'gitleaks', 'report.md'), 'utf8');
const results = (repo: string, data = join(repo, '.scanboard')) => JSON.parse(readFileSync(join(data, 'gitleaks', 'results.json'), 'utf8'));
/** the image the (first) image scan read */
const imageOf = (repo: string) => (results(repo).scans as { scan: string; image?: string }[]).find((s) => s.scan === 'image')?.image;
/** The "Not scanned" section of report.md. */
const notScanned = (md: string) => md.slice(md.indexOf('## Not scanned'));

const folderOf = (dir: string) => basename(dir).toLowerCase();

describe('scanboard tool gitleaks: arguments', () => {
  it('--help: the usage, exit 0, nothing run', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks());
    const r = await run(repo, ['--help']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/^Usage: scanboard tool gitleaks \[history\] \[tree\] \[image\]/);
    expect(calls().filter((c) => basename(c.cmd) !== 'git')).toEqual([]); // git: only loading the project
  });

  it('an unknown option or scan: the problem and the usage, exit 2', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks());
    const bad = await run(repo, ['--bogus']);
    expect(bad.code).toBe(2);
    expect(bad.err).toMatch(/Unknown option '--bogus'[\s\S]*Usage:/);

    const scan = await run(repo, ['history', 'files']);
    expect(scan.code).toBe(2);
    expect(scan.err).toMatch(/Unknown scan "files": use history, tree, image\.[\s\S]*Usage:/);
    expect(scans()).toEqual([]);
  });

  it('gitleaks not installed: exit 2 before any scan', async () => {
    const repo = tempRepo();
    fakeTools(); // gitleaks and docker: not found
    const r = await run(repo);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/gitleaks not found: install it/);
    expect(existsSync(join(repo, '.scanboard'))).toBe(false);
  });

  it('a broken scanboard.json: exit 2 with the problem', async () => {
    const repo = tempRepo({ 'scanboard.json': '{ "gitleaks": { "allowlists": [{ "description": "x" }] } }' });
    fakeTools(...gitleaks());
    const r = await run(repo, ['tree']);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/gitleaks\.allowlists/);
    expect(calls().filter((c) => basename(c.cmd).startsWith('gitleaks'))).toEqual([]);
  });

  it('gitleaks failing (its own error, not findings): exit 2', async () => {
    const repo = tempRepo();
    fakeTools(tool('gitleaks', { status: 1 }, isScan), ...gitleaks());
    const r = await run(repo, ['tree']);
    expect(r.code).toBe(2);
    expect(r.out).toMatch(/✖ gitleaks exited with 1/);
    expect(existsSync(join(repo, '.scanboard', 'gitleaks', 'report.md'))).toBe(false);
  });

  it('gitleaks that does not start: exit 2 with the reason', async () => {
    const repo = tempRepo();
    fakeTools(tool('gitleaks', { status: null, error: new Error('spawn gitleaks EACCES') }, isScan), ...gitleaks());
    const r = await run(repo, ['history']);
    expect(r.code).toBe(2);
    expect(r.out).toMatch(/✖ gitleaks exited with spawn gitleaks EACCES/);
  });
});

describe('scanboard tool gitleaks: a clean run', () => {
  it('all three scans, the image not built: history and tree clean, image skipped with a note, exit 0', async () => {
    const repo = tempRepo({ 'src/index.ts': 'export {};\n', '.gitignore': '/.scanboard/\n' });
    const image = `${folderOf(repo)}:latest`;
    fakeTools(...gitleaks(), tool('docker', { status: 1 })); // no image at all
    const r = await run(repo);
    expect(r.code).toBe(0);

    // the scans, with the same fixed arguments: redacted, the leak exit code, a JSON report in the data folder
    expect(scans().map(scanOf)).toEqual(['history', 'tree']);
    const tail = ['--redact', '--no-banner', '--exit-code', '3', '-f', 'json', '-r'];
    expect(scanCall('history').args).toEqual(['git', '--log-opts=--all', '.', ...tail, join('.scanboard', 'gitleaks', 'history.json')]);
    expect(scanCall('tree').args).toEqual(['dir', '.', ...tail, join('.scanboard', 'gitleaks', 'tree.json')]);
    for (const c of scans()) expect(c.cwd).toBe(repo);
    // the image looked for (scannedImage: latest, then the legacy local tag; then the scan itself): never created
    expect(dockerCalls().map((c) => c.args.slice(0, 3))).toEqual([
      ['image', 'inspect', image],
      ['image', 'inspect', `${folderOf(repo)}:local`],
      ['image', 'inspect', image],
    ]);

    expect(r.out).toMatch(/Secret scan · history, tree, image · image .*:latest/);
    expect(r.out).toMatch(/1 commits on every branch and tag/);
    expect(r.out).toMatch(/skipped: no local image ".*:latest": build it first/);
    expect(r.out).toMatch(/history +clean \(\d+ms\) · report: .*history\.json/);
    expect(r.out).toMatch(/image +skipped \(no local image/);
    expect(r.out).not.toMatch(/OWN SECRET finding/);

    const md = report(repo);
    expect(md).toMatch(/^# Secret scan report/);
    expect(md).toMatch(/- \*\*gitleaks:\*\* 8\.30\.1, default rules\n/);
    expect(md).toMatch(/- \*\*Commit:\*\* [0-9a-f]{7,}\n/); // the data folder is git-ignored: nothing uncommitted
    expect(md).toMatch(/\*\*✅ No findings\*\* in the scans that ran \(one was skipped, see below\)/);
    expect(md).toMatch(/\| history \| 1 commits on every branch and tag \| ✅ clean \| \d+ms \| \[history\.json\]\(history\.json\) \|/);
    expect(md).toMatch(/\| image \| Docker image `.*:latest` \| ⏭ skipped: no local image ".*:latest": build it first .* \| — \|/);
    expect(md).not.toMatch(/## Findings/);
    // what wasn't scanned: nothing in the history, the tree's own allowlists; the image skipped altogether
    expect(notScanned(md)).toMatch(/- \*\*history:\*\* nothing skipped\n- \*\*tree:\*\*\n/);
    expect(notScanned(md)).not.toMatch(/\*\*image:\*\*/);
    expect(notScanned(md)).not.toMatch(/where secrets belong/); // no env file: no pattern, not listed

    expect(results(repo)).toEqual({
      gitleaks: '8.30.1',
      scans: [
        { scan: 'history', target: '1 commits on every branch and tag', ms: expect.any(Number), leaks: [] },
        { scan: 'tree', target: 'working tree, git-ignored files included', ms: expect.any(Number), leaks: [] },
        {
          scan: 'image',
          image,
          target: `Docker image \`${image}\``,
          skipped: expect.stringMatching(/^no local image/),
          ms: expect.any(Number),
        },
      ],
    });
  });

  it('only the scans named, in their fixed order; the report says when the data folder is uncommitted', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks());
    const r = await run(repo, ['tree', 'history']);
    expect(r.code).toBe(0);
    expect(scans().map(scanOf)).toEqual(['history', 'tree']);
    expect(r.out).toMatch(/▶ \[1\/2\] Scan history[\s\S]*▶ \[2\/2\] Scan tree/);
    expect(r.out).not.toMatch(/· image/);
    expect(calls().some((c) => basename(c.cmd).startsWith('docker'))).toBe(false);
    const md = report(repo);
    expect(md).toMatch(/\*\*Commit:\*\* [0-9a-f]+ \+ uncommitted changes/); // .scanboard/ is not git-ignored here
    expect(md).toMatch(/\*\*✅ Clean:\*\* no findings/);
    expect(results(repo).scans.some((s: { image?: string }) => s.image)).toBe(false); // no image scan, no image
  });

  it('the history config: default rules, nothing allowlisted (a committed .env or build output is a finding)', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks());
    await run(repo, ['history']);
    const c = configOf('history');
    expect(c.head).toBe('[extend]\nuseDefault = true');
    expect(c.rules).toEqual([]);
    expect(c.allowlists).toEqual([]);
  });

  it('GITLEAKS_CONFIG is not passed on: it would win over GITLEAKS_CONFIG_TOML', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks());
    await run(repo, ['tree'], { GITLEAKS_CONFIG: join(repo, 'other.toml'), SOME_OTHER: 'kept' });
    const env = scanCall('tree').env!;
    expect(env).not.toHaveProperty('GITLEAKS_CONFIG');
    expect(env.SOME_OTHER).toBe('kept');
    expect(env.GITLEAKS_CONFIG_TOML).toMatch(/^\[extend\]\nuseDefault = true\n/);
  });

  it('not a git repository: the tree is scanned, the report has no commit', async () => {
    const dir = tempDir({ 'scanboard.json': '{}' });
    fakeTools(...gitleaks());
    const r = await run(dir, ['tree']);
    expect(r.code).toBe(0);
    expect(report(dir)).not.toMatch(/\*\*Commit:\*\*/);
  });
});

describe('scanboard tool gitleaks: the tree allowlists', () => {
  it('env files, .git, the data folder, packages, Next.js keys and caches, source maps, Python envs: skipped; the rest scanned', async () => {
    const repo = tempRepo({ '.env': 'API_KEY=fake-value-not-real-0001\n' });
    fakeTools(...gitleaks());
    expect((await run(repo, ['tree'])).code).toBe(0);
    const c = configOf('tree');
    const skipped = (p: string) => skippedBy(c, p);

    expect(skipped('.env')).toEqual(['where secrets belong: the env files the own secrets are read from']);
    expect(skipped('sub/.env')).toEqual([]); // only the root's
    expect(skipped('.git/config')).toEqual(["git's own files: the history scan reads the commits"]);
    expect(skipped('.scanboard/gitleaks/history.json')).toEqual(["scanboard's own output: reports, the image export, CodeQL databases"]);
    expect(skipped('node_modules/pkg/index.js')).toHaveLength(1);
    expect(skipped('apps/web/node_modules/pkg/index.js')).toHaveLength(1);
    // Next.js: the generated keys anywhere under .next; the dev and build caches and trace (tree only)
    expect(skipped('.next/prerender-manifest.json')).toEqual([expect.stringMatching(/^keys Next\.js generates/)]);
    expect(skipped('apps/web/.next/server/server-reference-manifest.json')).toHaveLength(1);
    expect(skipped('.next/cache/webpack/client.pack')).toEqual([expect.stringMatching(/^Next\.js's dev server and build caches/)]);
    expect(skipped(String.raw`apps\web\.next\dev\server\chunks\x.js`)).toHaveLength(1);
    expect(skipped('.next/trace')).toHaveLength(1);
    expect(skipped('.next/server/app/page.js')).toEqual([]); // what ships is scanned
    expect(skipped('.next/standalone/server.js')).toEqual([]);
    expect(skipped('.next/static/chunks/main.js.map')).toEqual([expect.stringMatching(/^source maps/)]);
    expect(skipped('.venv/lib/site.py')).toHaveLength(1);
    expect(skipped('svc/__pycache__/x.pyc')).toHaveLength(1);
    // ordinary sources, and vendor/, bin/ without php or dotnet projects
    for (const p of ['src/index.ts', 'vendor/lib.php', 'tools/bin/run', 'my.next/cache/x', 'next/cache/x']) expect(skipped(p)).toEqual([]);

    // the report lists them, with the patterns as given
    const md = notScanned(report(repo));
    expect(md).toMatch(/- \*\*tree:\*\*\n {2}- where secrets belong: the env files the own secrets are read from: `\^\\\.env\$`\n/);
    expect(md).toMatch(
      / {2}- Next\.js's dev server and build caches \(\.next\/dev, \.next\/cache, \.next\/trace\): local, rebuilt, never deployed: `/,
    );
  });

  it('the config allowlists: paths, files (globs) and rules, in the tree and the image; the report says which rules', async () => {
    const repo = tempRepo({
      'scanboard.json': JSON.stringify({
        image: { name: 'web:test' },
        gitleaks: {
          allowlists: [
            {
              description: 'test fixtures with fake keys',
              paths: [String.raw`^test[\\/]fixtures[\\/]`],
              files: ['**/*.snap'],
              rules: ['generic-api-key', 'jwt'],
            },
            { description: 'docs examples', files: ['docs/examples/'] },
          ],
        },
      }),
    });
    fakeTools(...gitleaks(), ...docker('web:test'));
    const r = await run(repo);
    expect(r.code).toBe(0);

    for (const scan of ['tree', 'image'] as const) {
      const c = configOf(scan);
      const fixtures = c.allowlists.find((a) => a.description === 'test fixtures with fake keys')!;
      expect(fixtures.targetRules).toEqual(['generic-api-key', 'jwt']);
      const docs = c.allowlists.find((a) => a.description === 'docs examples')!;
      expect(docs.targetRules).toBeUndefined();
      const by = (p: string) => skippedBy({ ...c, allowlists: [fixtures, docs] }, p);
      expect(by('test/fixtures/keys.json')).toEqual(['test fixtures with fake keys']);
      expect(by('src/__snapshots__/a.test.ts.snap')).toEqual(['test fixtures with fake keys']);
      expect(by('docs/examples/config.md')).toEqual(['docs examples']);
      expect(by('.scanboard/gitleaks/image.tar!app/docs/examples/x.env')).toEqual(['docs examples']); // inside the image
      expect(by('docs/guide.md')).toEqual([]);
      expect(by('src/fixtures/keys.json')).toEqual([]);
    }
    const md = notScanned(report(repo));
    expect(md).toMatch(
      /- test fixtures with fake keys \(only `generic-api-key`, `jwt`\): `\^test\[\\\\\/\]fixtures\[\\\\\/\]`, `\*\*\/\*\.snap`/,
    );
    expect(md).toMatch(/- docs examples: `docs\/examples\/`/);
    // listed under both the tree and the image
    expect(md.match(/test fixtures with fake keys/g)).toHaveLength(2);
  });

  it('php and dotnet projects: vendor/, bin/ and obj/ only under them; any vendor/ in the image', async () => {
    const repo = tempRepo({
      'scanboard.json': JSON.stringify({
        image: { name: 'web:test' },
        projects: [
          { type: 'php', path: '.' },
          { type: 'php', path: 'apps/shop' },
          { type: 'dotnet', path: 'api/Api.csproj' },
          { type: 'dotnet', path: 'App.sln' },
        ],
      }),
      'composer.json': '{}',
      'apps/shop/composer.json': '{}',
      'api/Api.csproj': '<Project />',
      'App.sln': '',
    });
    fakeTools(...gitleaks(), ...docker('web:test'));
    expect((await run(repo, ['tree', 'image'])).code).toBe(0);

    const tree = configOf('tree');
    const php = tree.allowlists.find((a) => a.description.startsWith("the php projects' Composer packages"))!;
    expect(php.paths).toHaveLength(2);
    const dotnet = tree.allowlists.find((a) => a.description.startsWith("the dotnet projects' build output"))!;
    const only = (paths: string[], p: string) => paths.some((r) => new RegExp(r).test(p));
    expect(only(php.paths, 'vendor/autoload.php')).toBe(true);
    expect(only(php.paths, 'apps/shop/vendor/x.php')).toBe(true);
    expect(only(php.paths, String.raw`vendor\autoload.php`)).toBe(true);
    expect(only(php.paths, 'lib/vendor/x.php')).toBe(false);
    expect(only(dotnet.paths.slice(0, 1), 'api/bin/Debug/Api.dll')).toBe(true);
    expect(only(dotnet.paths.slice(0, 1), 'api/src/obj/project.assets.json')).toBe(true);
    expect(only(dotnet.paths.slice(0, 1), 'tools/bin/run')).toBe(false);
    expect(only(dotnet.paths.slice(1), 'tools/bin/run')).toBe(true); // App.sln: the root is a dotnet project

    const image = configOf('image');
    const skipped = (p: string) => skippedBy(image, `.scanboard/gitleaks/image.tar!${p}`);
    expect(skipped('var/www/vendor/x.php')).toEqual([expect.stringMatching(/^Composer packages installed into the image/)]);
    expect(image.allowlists.some((a) => a.description.startsWith("the php projects'"))).toBe(false);
  });
});

describe('scanboard tool gitleaks: the image', () => {
  it('a local image: created, exported, the tar scanned, then removed; image-only allowlists', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks(), ...docker('shop:1.2'));
    const r = await run(repo, ['image', '--image', 'shop:1.2']);
    expect(r.code).toBe(0);
    const tar = join('.scanboard', 'gitleaks', 'image.tar');
    expect(dockerCalls().map((c) => c.args)).toEqual([
      ['image', 'inspect', 'shop:1.2'],
      ['create', 'shop:1.2'],
      ['export', 'c0ffee', '-o', tar],
      ['rm', 'c0ffee'],
    ]);
    expect(scanCall('image').args.slice(0, 4)).toEqual(['dir', tar, '--max-archive-depth', '1']);
    expect(existsSync(join(repo, tar))).toBe(false); // the export is deleted
    expect(r.out).toMatch(/exporting the filesystem of shop:1\.2/);

    const c = configOf('image');
    const skipped = (p: string) => skippedBy(c, `${tar.replace(/\\/g, '/')}!${p}`);
    expect(skipped('usr/local/include/node/v8-internal.h')).toEqual([expect.stringMatching(/^Node\.js's own C\/C\+\+ headers/)]);
    expect(skipped('usr/local/lib/python3.12/site-packages/x.py')).toEqual([
      expect.stringMatching(/^packages installed into an image's Python/),
    ]);
    expect(skipped('usr/lib/python3/dist-packages/x.py')).toHaveLength(1);
    expect(skipped('usr/share/dotnet/shared/x.dll')).toHaveLength(1);
    expect(skipped('usr/local/lib/php/pear/x.php')).toHaveLength(1);
    expect(skipped('app/node_modules/x/index.js')).toHaveLength(1);
    expect(skipped('app/.next/preview-props.json')).toHaveLength(1);
    // what the tree skips but the image doesn't: caches shipped by mistake, the env files, the data folder, vendor/
    for (const p of ['app/.next/cache/fetch-cache/x', 'app/.env', 'app/.scanboard/x', 'app/vendor/x.php', 'app/.next/server/page.js'])
      expect(skipped(p)).toEqual([]);
    expect(c.allowlists.some((a) => a.description.startsWith('where secrets belong'))).toBe(false);

    const md = report(repo);
    expect(md).toMatch(/\| image \| Docker image `shop:1\.2` \| ✅ clean \|/);
    expect(notScanned(md)).toMatch(/- \*\*image:\*\*\n {2}- third-party packages/);
    expect(imageOf(repo)).toBe('shop:1.2');
  });

  it('several images: one scan each, the first in image.tar/json, the others in image-<name>.*; one not built, skipped', async () => {
    const repo = tempRepo({
      'scanboard.json': JSON.stringify({ image: [{ name: 'web:1' }, { name: 'worker:1', context: 'worker' }, { name: 'gone:1' }] }),
    });
    fakeTools(
      ...gitleaks(),
      tool('docker', { status: 0 }, (a) => a[0] === 'image' && a[2] === 'worker:1'),
      ...docker('web:1'),
    );
    const r = await run(repo, []);
    expect(r.code).toBe(0);
    const gl = join('.scanboard', 'gitleaks');
    expect(
      dockerCalls()
        .filter((c) => c.args[0] === 'export')
        .map((c) => c.args[3]),
    ).toEqual([join(gl, 'image.tar'), join(gl, 'image-worker-1.tar')]);
    expect(scans().map((c) => flag(c.args, '-r'))).toEqual(
      ['history', 'tree', 'image', 'image-worker-1'].map((n) => join(gl, `${n}.json`)),
    );
    expect(r.out).toMatch(/Secret scan · history, tree, image · images web:1, worker:1, gone:1/);
    expect(r.out).toMatch(/▶ \[3\/5\] Scan image web:1[\s\S]*▶ \[4\/5\] Scan image worker:1[\s\S]*▶ \[5\/5\] Scan image gone:1/);
    const imageScans = results(repo).scans.filter((s: { scan: string }) => s.scan === 'image');
    expect(imageScans.map((s: { image: string; skipped?: string }) => [s.image, !!s.skipped])).toEqual([
      ['web:1', false],
      ['worker:1', false],
      ['gone:1', true],
    ]);
    const md = report(repo);
    expect(md).toMatch(/\| image \| Docker image `web:1` \| ✅ clean \| .* \| \[image\.json\]\(image\.json\) \|/);
    expect(md).toMatch(/\| image \| Docker image `worker:1` \| ✅ clean \| .* \| \[image-worker-1\.json\]\(image-worker-1\.json\) \|/);
    expect(md).toMatch(/\| image \| Docker image `gone:1` \| ⏭ skipped: no local image "gone:1"/);
    expect(notScanned(md).match(/\*\*image:\*\*/g)).toHaveLength(1); // the same allowlists for every image

    // image asked for: every image must be there, checked before anything is scanned
    fakeTools(...gitleaks(), ...docker('web:1'));
    const asked = await run(repo, ['history', 'image']);
    expect(asked.code).toBe(2);
    expect(asked.err).toMatch(/no local images "worker:1", "gone:1": build them first/);
    expect(scans()).toEqual([]);
  });

  it('only the tag of scanboard before 0.7 there: that image is scanned', async () => {
    const repo = tempRepo();
    const legacy = `${folderOf(repo)}:local`;
    fakeTools(...gitleaks(), ...docker(legacy));
    const r = await run(repo, ['image']);
    expect(r.code).toBe(0);
    expect(dockerCalls().find((c) => c.args[0] === 'create')!.args).toEqual(['create', legacy]);
    expect(imageOf(repo)).toBe(legacy);
  });

  it('`image` asked and no such image: exit 2, nothing scanned', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks(), ...docker('other:1'));
    const r = await run(repo, ['image', '--image', 'missing:1']);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/no local image "missing:1": build it first/);
    expect(scans()).toEqual([]);
  });

  it('docker create failing: an error, nothing to remove', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks(), ...docker('shop:1', { create: 1 }));
    await expect(run(repo, ['image', '--image', 'shop:1'])).rejects.toThrow('docker create failed: no space left');
    expect(dockerCalls().some((c) => c.args[0] === 'rm')).toBe(false);
  });

  it('docker export failing: an error, the container and the partial tar removed all the same', async () => {
    const repo = tempRepo();
    fakeTools(...gitleaks(), ...docker('shop:1', { export: 1 }));
    await expect(run(repo, ['image', '--image', 'shop:1'])).rejects.toThrow('docker export failed: export broke');
    expect(dockerCalls().at(-1)!.args).toEqual(['rm', 'c0ffee']);
    expect(existsSync(join(repo, '.scanboard', 'gitleaks', 'image.tar'))).toBe(false);
    expect(scans()).toEqual([]);
  });
});

describe('scanboard tool gitleaks: own secrets', () => {
  it('the secret values of the env files become rules; never printed or written anywhere but the config', async () => {
    const outside = tempDir({ 'shared.env': 'SHARED_TOKEN=fake-outside-token-0005\n' });
    const repo = tempRepo({
      '.env': [
        '# a comment line',
        'API_KEY=fake-key-0000-aaaa',
        'export DB_PASSWORD="fake pass 1111"',
        "SECRET_TOKEN='fake-quoted-2222'",
        'AUTH_SECRET=fake-3333-bbbb   # what it is',
        'SHORT_KEY=abc', // too short
        'REF_KEY=${API_KEY}', // a reference, not a value
        "ODD_KEY=fake'''9999999", // can't go in a TOML literal string
        'PUBLIC_URL=https://example.invalid/not-a-secret', // not a secret's name
        'DUP_TOKEN=fake-key-0000-aaaa', // the same value again
        'API_KEY=fake-key-0000-cccc', // the same name, another value, the same file
        'API_KEY=fake-key-0000-dddd',
        'not a variable line',
      ].join('\n'),
      '.env.local': 'API_KEY=fake-local-4444\r\nPASSWD=fake.regex+chars(5)\r\n',
      '.env.example': 'EXAMPLE_KEY=fake-example-5555\n', // examples are not read
      'config/extra.env': 'EXTRA_CREDENTIAL=fake-extra-6666\n',
    });
    fakeTools(...gitleaks());
    const r = await run(repo, [
      'history',
      'tree',
      '--env-file',
      'config/extra.env',
      '--env-file',
      join(outside, 'shared.env'),
      '--env-file',
      'gone.env',
    ]);
    expect(r.code).toBe(0);

    const want = [
      { id: 'own-secret-api-key', description: 'Value of API_KEY from .env', value: 'fake-key-0000-aaaa' },
      { id: 'own-secret-db-password', description: 'Value of DB_PASSWORD from .env', value: 'fake pass 1111' },
      { id: 'own-secret-secret-token', description: 'Value of SECRET_TOKEN from .env', value: 'fake-quoted-2222' },
      { id: 'own-secret-auth-secret', description: 'Value of AUTH_SECRET from .env', value: 'fake-3333-bbbb' },
      { id: 'own-secret-api-key-env', description: 'Value of API_KEY from .env', value: 'fake-key-0000-cccc' },
      { id: 'own-secret-api-key-env3', description: 'Value of API_KEY from .env', value: 'fake-key-0000-dddd' },
      { id: 'own-secret-api-key-envlocal', description: 'Value of API_KEY from .env.local', value: 'fake-local-4444' },
      { id: 'own-secret-passwd', description: 'Value of PASSWD from .env.local', value: 'fake.regex+chars(5)' },
      { id: 'own-secret-extra-credential', description: 'Value of EXTRA_CREDENTIAL from config/extra.env', value: 'fake-extra-6666' },
      {
        id: 'own-secret-shared-token',
        description: `Value of SHARED_TOKEN from ${join(outside, 'shared.env')}`,
        value: 'fake-outside-token-0005',
      },
    ];
    for (const scan of ['history', 'tree'] as const) {
      const rules = configOf(scan).rules;
      expect(rules.map(({ id, description }) => ({ id, description }))).toEqual(want.map(({ id, description }) => ({ id, description })));
      // each regex finds its value literally, and only it
      rules.forEach((rule, i) => {
        const re = new RegExp(rule.regex);
        expect(re.test(`x = "${want[i].value}"`)).toBe(true);
        expect(re.test(want[i].value.replace(/[.+(]/g, 'X'))).toBe(want[i].value === want[i].value.replace(/[.+(]/g, 'X'));
      });
    }

    // the tree skips the env files inside the repository (the missing one too), not the one outside it
    const envList = configOf('tree').allowlists.find((a) => a.description.startsWith('where secrets belong'))!;
    expect(envList.paths).toEqual(['^\\.env$', '^\\.env\\.local$', '^config[\\\\/]extra\\.env$', '^gone\\.env$']);
    const tree = configOf('tree');
    expect(skippedBy(tree, String.raw`config\extra.env`)).toHaveLength(1);
    expect(skippedBy(tree, '.env.example')).toEqual([]);

    // names and files only
    const md = report(repo);
    expect(md).toMatch(/default rules \+ 10 own-secret rule\(s\)/);
    expect(md).toMatch(/\*\*Own secrets searched\*\* \(names only, values never shown\): `API_KEY` \(\.env\), `DB_PASSWORD` \(\.env\)/);
    expect(md).toMatch(/`EXTRA_CREDENTIAL` \(config\/extra\.env\)/);
    expect(r.out).toMatch(/also searching for 10 own secret value\(s\): API_KEY \(\.env\), DB_PASSWORD \(\.env\)/);
    const written = r.out + r.err + md + readFileSync(join(repo, '.scanboard', 'gitleaks', 'results.json'), 'utf8');
    for (const { value } of want) expect(written).not.toContain(value);
    expect(existsSync(join(repo, '.scanboard', 'gitleaks', 'config.toml'))).toBe(false);
  });

  it('envFiles in scanboard.json: those files only', async () => {
    const repo = tempRepo({
      'scanboard.json': JSON.stringify({ envFiles: ['secrets/app.env'] }),
      '.env': 'API_KEY=fake-not-read-0007\n',
      'secrets/app.env': 'APP_SECRET=fake-read-0008\n',
    });
    fakeTools(...gitleaks());
    await run(repo, ['tree']);
    const c = configOf('tree');
    expect(c.rules.map((x) => x.id)).toEqual(['own-secret-app-secret']);
    expect(c.allowlists.find((a) => a.description.startsWith('where secrets belong'))!.paths).toEqual(['^secrets[\\\\/]app\\.env$']);
  });

  it('no env file at all: said so, not an empty list', async () => {
    const repo = tempRepo({ 'a.txt': 'x\n' });
    fakeTools(...gitleaks());
    const r = await run(repo, ['tree']);
    expect(r.out).toMatch(/ {2}no env file: default rules only/);
    expect(report(repo)).toMatch(/\*\*Own secrets searched:\*\* none, no env file\n/);
  });

  it('env files with no secret value: default rules only, said so', async () => {
    const repo = tempRepo({ '.env': 'PORT=3000\nAPI_KEY=short\n', '.env.local': 'NODE_ENV=development\n' });
    fakeTools(...gitleaks());
    const r = await run(repo, ['tree']);
    expect(r.out).toMatch(/no secret values in \.env \/ \.env\.local: default rules only/);
    expect(report(repo)).toMatch(/\*\*Own secrets searched:\*\* none, no secret values in `\.env` \/ `\.env\.local`/);
    expect(configOf('tree').rules).toEqual([]);
  });

  it('an env file that exists but cannot be read (a folder): an error, not silently skipped', async () => {
    const repo = tempRepo({ 'conf/.env/keep': '' });
    fakeTools(...gitleaks());
    await expect(run(repo, ['tree', '--env-file', 'conf/.env'])).rejects.toThrow(/EISDIR/);
    expect(scans()).toEqual([]);
  });
});

describe('scanboard tool gitleaks: findings', () => {
  const fp = (s: string) => `fingerprint-${s}`;

  it('findings in every scan: the report, results.json, the console, exit 1', async () => {
    const repo = tempRepo({ '.env': 'API_KEY=fake-key-0000-aaaa\n', '.gitignore': '/.scanboard/\n' });
    const history: Leak[] = [
      {
        RuleID: 'generic-api-key',
        Description: 'Generic API Key',
        File: 'config/old.js',
        StartLine: 4,
        Commit: '0123456789abcdef',
        Fingerprint: fp('h1'),
      },
      {
        RuleID: 'own-secret-api-key',
        Description: 'Value of API_KEY from .env',
        File: 'src/app.ts',
        StartLine: 9,
        Commit: 'fedcba9876543210',
        Fingerprint: fp('h2'),
      },
    ];
    const tree: Leak[] = [
      {
        RuleID: 'aws-access-token',
        Description: 'AWS',
        File: String.raw`src\my file_[1].ts`,
        StartLine: 3,
        Commit: '',
        Fingerprint: fp('t1'),
      },
      {
        RuleID: 'own-secret-api-key',
        Description: 'Value of API_KEY from .env',
        File: 'logs/dev.log',
        StartLine: 120,
        Commit: '',
        Fingerprint: fp('t2'),
      },
    ];
    const image: Leak[] = [
      {
        RuleID: 'own-secret-api-key',
        Description: 'Value of API_KEY from .env',
        File: String.raw`.scanboard\gitleaks\image.tar!app/.env`,
        StartLine: 1,
        Fingerprint: fp('i1'),
      },
    ];
    fakeTools(...gitleaks({ history, tree, image }), ...docker('web:1'));
    const r = await run(repo, ['--image', 'web:1']);
    expect(r.code).toBe(1);

    const md = report(repo);
    expect(md).toMatch(/\*\*❌ 5 finding\(s\)\*\*, of which \*\*3 own secret\(s\)\*\*: real keys outside their env file/);
    expect(md).toMatch(/\| history \| 1 commits on every branch and tag \| ❌ 2 finding\(s\) \|/);
    // history: a commit column; own secrets first; locations as code, nothing local to open
    const historySection = md.slice(md.indexOf('### history (2)'), md.indexOf('### tree'));
    expect(historySection).toContain('| Kind | Rule | Location | Commit | Fingerprint |');
    const rows = historySection.split('\n').filter((l) => l.startsWith('| 🔑') || l.startsWith('| rule'));
    expect(rows).toEqual([
      '| 🔑 **own secret** | Value of API\\_KEY from .env | `src/app.ts:9` | `fedcba98` | `fingerprint-h2` |',
      '| rule match | `generic-api-key` | `config/old.js:4` | `01234567` | `fingerprint-h1` |',
    ]);
    // tree: no commit column; a link to the file from the report's folder, the path escaped and encoded
    const treeSection = md.slice(md.indexOf('### tree (2)'), md.indexOf('### image'));
    expect(treeSection).toContain('| Kind | Rule | Location | Fingerprint |');
    expect(treeSection).toContain(
      '| 🔑 **own secret** | Value of API\\_KEY from .env | [logs/dev.log:120](../../logs/dev.log#L120) | `fingerprint-t2` |',
    );
    expect(treeSection).toContain(
      '| rule match | `aws-access-token` | [src/my file\\_\\[1\\].ts:3](../../src/my%20file_%5B1%5D.ts#L3) | `fingerprint-t1` |',
    );
    // image: the path inside the image
    expect(md).toContain('| 🔑 **own secret** | Value of API\\_KEY from .env | `app/.env:1` | `fingerprint-i1` |');
    expect(md).toMatch(/## What to do\n\n- \*\*Own secret:\*\* .*rotate the key/);
    expect(md).not.toContain('fake-key-0000-aaaa');

    const res = results(repo);
    expect(res.scans.map((s: { leaks: unknown[] }) => s.leaks.length)).toEqual([2, 2, 1]);
    expect(res.scans[0].leaks[1]).toEqual({
      rule: 'own-secret-api-key',
      description: 'Value of API_KEY from .env',
      own: true,
      file: 'src/app.ts',
      line: 9,
      commit: 'fedcba9876543210',
      fingerprint: 'fingerprint-h2',
    });
    expect(res.scans[1].leaks[0]).toEqual({
      rule: 'aws-access-token',
      description: 'AWS',
      own: false,
      file: 'src/my file_[1].ts',
      line: 3,
      fingerprint: 'fingerprint-t1',
    }); // an empty commit: none
    expect(res.scans[2].leaks[0].file).toBe('app/.env');

    expect(r.out).toMatch(/history +2 finding\(s\)/);
    expect(r.out).toContain('    [generic-api-key] config/old.js:4 @ 01234567');
    expect(r.out).toContain('    [OWN SECRET: Value of API_KEY from .env] src/app.ts:9 @ fedcba98');
    expect(r.out).toContain('    [OWN SECRET: Value of API_KEY from .env] logs/dev.log:120\n');
    expect(r.out).toContain('      fingerprint: fingerprint-t1');
    expect(r.out).toMatch(/An OWN SECRET finding is a real key outside its \.env file/);
    expect(r.out).toMatch(/Report: .*report\.md/);
  });

  it('rule matches only: no own-secret count in the summary', async () => {
    const repo = tempRepo();
    const tree: Leak[] = [{ RuleID: 'jwt', Description: 'JWT', File: 'a.txt', StartLine: 1, Fingerprint: fp('a') }];
    fakeTools(...gitleaks({ tree }));
    const r = await run(repo, ['tree']);
    expect(r.code).toBe(1);
    expect(report(repo)).toMatch(/\*\*❌ 1 finding\(s\)\*\*\n/);
  });
});

describe('scanboard tool gitleaks: --data-dir', () => {
  it('outside the project: the reports there, nothing in the project, no data folder to skip', async () => {
    const repo = tempRepo({ 'src/a.ts': 'export {};\n' });
    const data = tempDir();
    const tree: Leak[] = [{ RuleID: 'jwt', Description: 'JWT', File: 'src/a.ts', StartLine: 2, Fingerprint: 'fp' }];
    fakeTools(...gitleaks({ tree }));
    const r = await run(repo, ['tree'], { SCANBOARD_DATA_DIR: data });
    expect(r.code).toBe(1);
    expect(existsSync(join(repo, '.scanboard'))).toBe(false);
    expect(existsSync(join(data, 'gitleaks', 'tree.json'))).toBe(true);
    expect(configOf('tree').allowlists.some((a) => a.description.startsWith("scanboard's own output"))).toBe(false);
    const md = report(repo, data);
    expect(notScanned(md)).not.toMatch(/scanboard's own output/);
    // the link still reaches the file in the project
    const link = /\[src\/a\.ts:2\]\(([^)#]+)#L2\)/.exec(md)![1];
    expect(join(data, 'gitleaks', decodeURI(link))).toBe(join(repo, 'src', 'a.ts'));
  });

  it('elsewhere in the project: that folder is skipped, the links go up from there', async () => {
    const repo = tempRepo();
    const data = join(repo, 'out', 'scan');
    const tree: Leak[] = [{ RuleID: 'jwt', Description: 'JWT', File: 'b.txt', StartLine: 1, Fingerprint: 'fp' }];
    fakeTools(...gitleaks({ tree }));
    await run(repo, ['tree'], { SCANBOARD_DATA_DIR: data });
    const own = configOf('tree').allowlists.find((a) => a.description.startsWith("scanboard's own output"))!;
    expect(own.paths).toHaveLength(1);
    expect(new RegExp(own.paths[0]).test('out/scan/gitleaks/tree.json')).toBe(true);
    expect(new RegExp(own.paths[0]).test('out/scanner/x')).toBe(false);
    expect(scanCall('tree').args.at(-1)).toBe(join('out', 'scan', 'gitleaks', 'tree.json'));
    expect(report(repo, data)).toContain('[b.txt:1](../../../b.txt#L1)');
  });
});

describe('scanboard tool gitleaks: folder patterns', () => {
  // folderPattern once ended in `[\/]` (a plain template literal): with backslashes (gitleaks on Windows) the data
  // folder, and vendor/, bin/ and obj/ under php and dotnet projects in subfolders, were scanned after all
  it('match either slash after the folder', async () => {
    const repo = tempRepo({
      'scanboard.json': JSON.stringify({
        projects: [
          { type: 'php', path: 'apps/shop' },
          { type: 'dotnet', path: 'api/Api.csproj' },
        ],
      }),
      'apps/shop/composer.json': '{}',
      'api/Api.csproj': '<Project />',
    });
    fakeTools(...gitleaks());
    await run(repo, ['tree']);
    const c = configOf('tree');
    const skipped = (p: string) => skippedBy(c, p).length > 0;
    expect(
      [String.raw`.scanboard\gitleaks\tree.json`, String.raw`apps\shop\vendor\x.php`, String.raw`api\bin\Api.dll`].map(skipped),
    ).toEqual([true, true, true]);
  });
});
