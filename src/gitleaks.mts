/**
 * Secret scans with gitleaks, beyond what may already run on every change (a pre-commit hook on staged changes, a CI
 * job on pushed commits).
 *
 *   scanboard tool gitleaks                         # history + tree + image
 *   scanboard tool gitleaks history tree            # some of them
 *   scanboard tool gitleaks image --image my-tag    # another local image (repeatable; default: the names in "image",
 *                                                   # or <folder>:latest, or <folder>:local when only that exists)
 *
 *   history  every commit of every branch and tag: also commits made before a hook existed, or with --no-verify
 *   tree     the working tree including git-ignored files: build output (.next), local data, logs, anything that
 *            could be committed, pasted or shipped by mistake (not scanboard's own output folder: copies of the rest)
 *   image    the filesystem of each local Docker image (`docker export`): checks that no secret was baked in
 *
 * Besides gitleaks' default rules, every scan looks for the literal values of the secrets in the project's env files
 * (every .env* in the root but examples, or envFiles in scanboard.json, plus any --env-file): "own secrets",
 * found wherever they were copied, even in a format no rule recognises. The values reach gitleaks only through an
 * environment variable (GITLEAKS_CONFIG_TOML), never a file, and every report is redacted.
 *
 * Report: <dataDir>/gitleaks/report.md on every run (all scans, findings with links and fingerprints, what was
 * skipped), plus gitleaks' raw report per scan in <dataDir>/gitleaks/<scan>.json (image.json for the first image,
 * image-<name>.json for the others). False positives: add the
 * fingerprint to .gitleaksignore.
 * Exit code: 0 clean · 1 findings · 2 usage error, gitleaks missing, or the image missing when `image` was asked for.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { createSteps, fmt } from './cli-steps.mjs';
import { envFilesOf, globToRegex, imageSlug, loadProjectOrExit, projectDir, scannedImages, type Allowlist } from './config.mjs';
import { cutComment } from './text.mjs';

const project = loadProjectOrExit();

const SCANS = ['history', 'tree', 'image'] as const;
type Scan = (typeof SCANS)[number];

const USAGE = `Usage: scanboard tool gitleaks [history] [tree] [image] [--image <name>]... [--env-file <path>]...

  history            every commit of every branch and tag
  tree               the working tree, git-ignored files included (.next, .data, logs…)
  image              the filesystem of each local Docker image
  (none)             all three; an image is skipped with a note when it isn't built
  --image <name>     an image to scan, in place of the configured ones (repeatable; default: the names in "image"
                     in scanboard.json, or <folder>:latest, or <folder>:local when only that exists)
  --env-file <path>  another file to read own secrets from, besides the project's env files (repeatable); the tree
                     scan skips all of them, the other scans don't
  -h, --help`;

let parsed: { values: { image?: string[]; 'env-file'?: string[]; help?: boolean }; positionals: string[] };
try {
  parsed = parseArgs({
    options: {
      image: { type: 'string', multiple: true },
      'env-file': { type: 'string', multiple: true },
      help: { type: 'boolean', short: 'h' },
    },
    allowPositionals: true,
  });
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (parsed.values.help) {
  console.log(USAGE);
  process.exit(0);
}
const unknown = parsed.positionals.find((p) => !SCANS.includes(p as Scan));
if (unknown !== undefined) {
  console.error(`Unknown scan "${unknown}": use ${SCANS.join(', ')}.\n\n${USAGE}`);
  process.exit(2);
}
const explicit = parsed.positionals.length > 0;
const scans: Scan[] = explicit ? SCANS.filter((s) => parsed.positionals.includes(s)) : [...SCANS];

const { root } = project;
const imageNames: string[] = parsed.values.image ?? (scans.includes('image') ? scannedImages(project) : project.images.map((i) => i.name));
const out = project.dirs.gitleaks;
const outRel = relative(root, out);

/** What runs: history and tree once, image once per image. */
interface Job {
  scan: Scan;
  /** for an image scan: the image */
  image?: string;
  /**
   * The name of the scan's files: its raw report (<name>.json) and for an image the export (<name>.tar). The first
   * image's are image.*, the others' image-<name>.*: gitleaks' fingerprints carry the export's path, so the first
   * image's findings keep their IDs when another image is added.
   */
  name: string;
}
const jobs: Job[] = scans.flatMap((scan): Job[] =>
  scan === 'image'
    ? imageNames.map((image, i) => ({ scan, image, name: i === 0 ? 'image' : `image-${imageSlug(image)}` }))
    : [{ scan, name: scan }],
);

const { log, step, elapsed } = createSteps(jobs.length);

// ---------- own secrets: the values in the project's env files

/** Variables whose value is treated as a secret. */
const SECRET_NAME = /KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL/i;
const ENV_FILES = [...new Set([...envFilesOf(readdirSync(root), project.config.envFiles), ...(parsed.values['env-file'] ?? [])])];

const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The env files inside the repository, as path patterns for the tree scan's allowlist. */
function envFilePatterns(): string[] {
  return ENV_FILES.map((f) => relative(root, resolve(root, f)))
    .filter((rel) => rel && !rel.startsWith('..') && !isAbsolute(rel))
    .map(
      (rel) =>
        `^${rel
          .split(/[\\/]/)
          .map(escapeRegex)
          .join(String.raw`[\\/]`)}$`,
    );
}

interface OwnSecret {
  id: string;
  name: string;
  source: string;
  value: string;
}

function readIfExists(path: string): string | undefined {
  try {
    return readFileSync(path, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw e;
  }
}

function ownSecrets(): OwnSecret[] {
  const found: OwnSecret[] = [];
  const seen = new Set<string>();
  for (const source of ENV_FILES) {
    const text = readIfExists(resolve(root, source));
    if (!text) continue;
    for (const line of text.split(/\r?\n/)) {
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/.exec(line);
      if (!m || !SECRET_NAME.test(m[1])) continue;
      let value = m[2].trim();
      value = /^(["']).*\1$/.test(value) ? value.slice(1, -1) : cutComment(value);
      // too short to search for without false positives; or a reference to another variable, not a value
      if (value.length < 8 || value.includes('${') || value.includes("'''") || seen.has(value)) continue;
      seen.add(value);
      const base = `own-secret-${m[1].toLowerCase().replace(/_/g, '-')}`;
      // the same variable with another value in another env file: tell them apart by the file name
      let id = base;
      for (let i = 2; found.some((s) => s.id === id); i++) id = `${base}-${basename(source).replace(/\W/g, '')}${i > 2 ? i : ''}`;
      found.push({ id, name: m[1], source, value });
    }
  }
  return found;
}

// ---------- gitleaks config: default rules + own secrets + per-scan allowlists

/** A project-relative folder as a path pattern for gitleaks: either slash, from the start of the path. */
const folderPattern = (rel: string) =>
  `^${rel
    .replace(/\\/g, '/')
    .split('/')
    .filter(Boolean)
    .map(escapeRegex)
    .join(String.raw`[\\/]`)}${String.raw`[\\/]`}`;

// paths as gitleaks reports them: relative to the scanned directory, `!` between an archive and a file inside it
const NODE_MODULES: Allowlist = {
  description: 'third-party packages (the audit and the image check cover them)',
  paths: [String.raw`(^|[\\/!])node_modules[\\/]`],
};
const NEXT_KEYS: Allowlist = {
  description: 'keys Next.js generates for each build (preview mode, server actions encryption), not ours',
  paths: [
    String.raw`(^|[\\/!])\.next[\\/](.*[\\/])?(preview-props\.json|server-reference-manifest\.json|prerender-manifest\.json|\.rscinfo|\.previewinfo)$`,
  ],
};
/**
 * The tree only: Next.js's dev server and build caches. They hold the env values the app read (that's how a cache
 * works), sit on the same disk as the env files, are rebuilt at will and never deployed: standalone output leaves them
 * out, and the image scan would see one shipped by mistake. What does ship (.next/server, .next/standalone) is
 * scanned.
 */
const NEXT_CACHES: Allowlist = {
  description: "Next.js's dev server and build caches (.next/dev, .next/cache, .next/trace): local, rebuilt, never deployed",
  paths: [String.raw`(^|[\\/])\.next[\\/](dev|cache)[\\/]`, String.raw`(^|[\\/])\.next[\\/]trace$`],
};
const SOURCE_MAPS: Allowlist = {
  description: 'source maps repeat the code next to them, which is scanned (their copies of libraries trip generic rules)',
  paths: [String.raw`\.js\.map$`],
};
const NODE_RUNTIME: Allowlist = {
  description: "Node.js's own C/C++ headers, in every official node image (V8's constants trip generic rules), not ours",
  paths: [String.raw`(^|!)usr[\\/]local[\\/]include[\\/]node[\\/]`],
};

const PYTHON_ENVS: Allowlist = {
  description: 'Python virtual environments and caches: third-party packages (pip-audit and the image check cover them)',
  paths: [String.raw`(^|[\\/!])\.?venv[\\/]`, String.raw`(^|[\\/!])(__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache)[\\/]`],
};
const PYTHON_RUNTIME: Allowlist = {
  description: "packages installed into an image's Python (the image check covers them)",
  paths: [String.raw`(^|!)usr[\\/](local[\\/])?lib[\\/]python3[^\\/]*[\\/](site|dist)-packages[\\/]`],
};
const DOTNET_RUNTIME: Allowlist = {
  description: "the shared .NET runtime in an image (Microsoft's, not ours)",
  paths: [String.raw`(^|!)usr[\\/]share[\\/]dotnet[\\/]`],
};
const PHP_RUNTIME: Allowlist = {
  description: "PHP's own files in an image: PEAR, the extensions (the official php images'), not ours",
  paths: [String.raw`(^|!)usr[\\/]local[\\/]lib[\\/]php[\\/]`],
};
/**
 * vendor/ under the php projects: Composer's third-party packages (composer audit and the image check cover them). Only
 * there: elsewhere a vendor/ folder can hold code a repository owns. In the image of a repository with php projects,
 * any vendor/.
 */
const phpVendor = (): Allowlist[] => {
  const dirs = project.projects.filter((p) => p.type === 'php').map(projectDir);
  if (!dirs.length) return [];
  return [
    {
      description: "the php projects' Composer packages (vendor/): third-party code, composer audit covers it",
      paths: dirs.map((d) => `${d === '.' ? '^' : folderPattern(d)}vendor[\\\\/]`),
    },
  ];
};
const PHP_VENDOR_IMAGE: Allowlist = {
  description: 'Composer packages installed into the image (vendor/): composer audit and the image check cover them',
  paths: [String.raw`(^|[\\/!])vendor[\\/]`],
};

/** bin/ and obj/ under the dotnet projects only: build output, copies of the sources; elsewhere a bin/ can be source */
const dotnetBuildOutput = (): Allowlist[] => {
  const dirs = project.projects.filter((p) => p.type === 'dotnet').map(projectDir);
  if (!dirs.length) return [];
  return [
    {
      description: "the dotnet projects' build output (bin/, obj/): copies of the sources and packages",
      paths: dirs.map((d) => `${d === '.' ? '^' : folderPattern(d)}(.*[\\\\/])?(bin|obj)[\\\\/]`),
    },
  ];
};

const ALLOWLISTS: Record<Scan, Allowlist[]> = {
  history: [], // a committed .env, build output or anything else is a finding
  tree: [
    { description: 'where secrets belong: the env files the own secrets are read from', paths: envFilePatterns() },
    { description: "git's own files: the history scan reads the commits", paths: [String.raw`^\.git[\\/]`] },
    // the project's own, from scanboard.json (gitleaks.allowlists)
    ...project.config.gitleaks.allowlists,
    // reports, the image export, CodeQL's databases (copies of the sources): all derived from what is scanned at its
    // source, so a secret there is reported where it really is, not again at a meaningless place. Outside the project
    // (--data-dir), the tree scan doesn't reach it: nothing to skip
    {
      description: "scanboard's own output: reports, the image export, CodeQL databases",
      paths: project.dataInProject ? [folderPattern(project.dataInProject)] : [],
    },
    NODE_MODULES,
    NEXT_KEYS,
    NEXT_CACHES,
    SOURCE_MAPS,
    PYTHON_ENVS,
    ...dotnetBuildOutput(),
    ...phpVendor(),
  ],
  image: [
    // the project's own too: a false positive in the build output is the same in the image (globs match there)
    ...project.config.gitleaks.allowlists,
    NODE_MODULES,
    NEXT_KEYS,
    SOURCE_MAPS,
    NODE_RUNTIME,
    PYTHON_ENVS,
    PYTHON_RUNTIME,
    DOTNET_RUNTIME,
    PHP_RUNTIME,
    ...(project.projects.some((p) => p.type === 'php') ? [PHP_VENDOR_IMAGE] : []),
  ],
};

const tomlString = (s: string) => JSON.stringify(s); // a JSON string is a valid TOML basic string

function gitleaksConfig(own: OwnSecret[], allowlists: Allowlist[]): string {
  const lines = ['[extend]', 'useDefault = true', ''];
  for (const s of own) {
    lines.push(
      '[[rules]]',
      `id = ${tomlString(s.id)}`,
      `description = ${tomlString(`Value of ${s.name} from ${s.source}`)}`,
      `regex = '''${escapeRegex(s.value)}'''`,
      '',
    );
  }
  for (const a of allowlists) {
    const paths = [...a.paths, ...(a.files ?? []).map(globToRegex)];
    if (!paths.length) continue; // e.g. no env file inside the repository: gitleaks rejects an allowlist without checks
    lines.push(
      '[[allowlists]]',
      `description = ${tomlString(a.description)}`,
      ...(a.rules?.length ? [`targetRules = [${a.rules.map(tomlString).join(', ')}]`] : []),
      `paths = [${paths.map((p) => `'''${p}'''`).join(', ')}]`,
      '',
    );
  }
  return lines.join('\n');
}

// ---------- running gitleaks

interface Leak {
  RuleID: string;
  Description: string;
  File: string;
  StartLine: number;
  Commit?: string;
  Fingerprint: string;
}

interface ScanResult {
  scan: Scan;
  image?: string;
  /** the raw report's name (<name>.json) */
  name: string;
  /** what was scanned, in words */
  target: string;
  leaks?: Leak[];
  skipped?: string;
  report?: string;
  ms: number;
}

const LEAK_EXIT = 3; // distinguishes "found something" from gitleaks' own errors (exit 1)

function gitleaks(name: string, args: string[], config: string): Leak[] {
  const reportRel = join(outRel, `${name}.json`);
  const env: NodeJS.ProcessEnv = { ...process.env, GITLEAKS_CONFIG_TOML: config };
  delete env.GITLEAKS_CONFIG; // it would take precedence over GITLEAKS_CONFIG_TOML
  const full = [...args, '--redact', '--no-banner', '--exit-code', String(LEAK_EXIT), '-f', 'json', '-r', reportRel];
  log(`$ gitleaks ${full.join(' ')}`);
  const r = spawnSync('gitleaks', full, { cwd: root, env, stdio: 'inherit' });
  if (r.status !== 0 && r.status !== LEAK_EXIT) {
    log(`✖ gitleaks exited with ${r.status ?? r.signal ?? r.error?.message}`);
    process.exit(2);
  }
  return JSON.parse(readFileSync(join(root, reportRel), 'utf8')) as Leak[];
}

function docker(args: string[]): { ok: boolean; out: string; err: string } {
  const r = spawnSync('docker', args, { cwd: root, encoding: 'utf8' });
  return { ok: r.status === 0, out: r.stdout?.trim() ?? '', err: (r.stderr || r.error?.message || '').trim() };
}

function runScan({ scan, image, name }: Job, own: OwnSecret[]): ScanResult {
  const start = performance.now();
  const config = gitleaksConfig(own, ALLOWLISTS[scan]);
  const done = (r: Omit<ScanResult, 'scan' | 'image' | 'name' | 'ms'>): ScanResult => ({
    scan,
    ...(image ? { image } : {}),
    name,
    ms: performance.now() - start,
    ...r,
  });
  const report = join(out, `${name}.json`);

  if (scan === 'history') {
    const commits = spawnSync('git', ['rev-list', '--all', '--count'], { cwd: root, encoding: 'utf8' }).stdout?.trim();
    const target = `${commits || '?'} commits on every branch and tag`;
    log(`  ${target}`);
    return done({ target, leaks: gitleaks(name, ['git', '--log-opts=--all', '.'], config), report });
  }

  if (scan === 'tree') {
    return done({ target: 'working tree, git-ignored files included', leaks: gitleaks(name, ['dir', '.'], config), report });
  }

  const imageName = image!;
  const target = `Docker image \`${imageName}\``;

  // image: export the filesystem of a container created (not started) from it, then scan the tar
  // asked for by name: every image was found there already (above)
  if (!explicit && !docker(['image', 'inspect', imageName]).ok) {
    const why = `no local image "${imageName}": build it first (scanboard --build, or docker build)`;
    log(`  skipped: ${why}`);
    return done({ target, skipped: why });
  }
  const tarRel = join(outRel, `${name}.tar`); // a fixed path keeps .gitleaksignore fingerprints stable (see Job)
  const created = docker(['create', imageName]);
  if (!created.ok) throw new Error(`docker create failed: ${created.err}`);
  try {
    log(`  exporting the filesystem of ${imageName}`);
    const exported = docker(['export', created.out, '-o', tarRel]);
    if (!exported.ok) throw new Error(`docker export failed: ${exported.err}`);
    return done({ target, leaks: gitleaks(name, ['dir', tarRel, '--max-archive-depth', '1'], config), report });
  } finally {
    docker(['rm', created.out]);
    rmSync(join(root, tarRel), { force: true }); // about 1 GB
  }
}

// ---------- Markdown report: every run, clean or not. Names and paths only: never a secret value.

const isOwn = (l: Leak) => l.RuleID.startsWith('own-secret-');
/** A scan's name, and with several images the image it read */
const labelOf = (r: ScanResult) => (r.image && imageNames.length > 1 ? `${r.scan} ${r.image}` : r.scan);
const mdEscape = (s: string) =>
  s
    .replace(/([\\`*_[\]|])/g, '\\$1')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
const code = (s: string) => `\`${s.replace(/`/g, "'")}\``;

/** Path as reported, made readable: forward slashes, and for the image the path inside it. */
const leakPath = (l: Leak) => l.File.split('!').pop()!.replace(/\\/g, '/');

const location = (l: Leak) => `${leakPath(l)}:${l.StartLine}${l.Commit ? ` @ ${l.Commit.slice(0, 8)}` : ''}`;

function markdownLocation(scan: Scan, l: Leak, reportPath: string): string {
  const where = `${leakPath(l)}:${l.StartLine}`;
  if (scan !== 'tree') return code(where); // a file at some commit, or inside the image: nothing local to open
  const rel = relative(dirname(reportPath), join(root, leakPath(l))).replace(/\\/g, '/');
  return `[${mdEscape(where)}](${encodeURI(rel)}#L${l.StartLine})`;
}

function renderMarkdown(results: ScanResult[], own: OwnSecret[], meta: { gitleaks: string; ms: number }, reportPath: string): string {
  const total = results.reduce((n, r) => n + (r.leaks?.length ?? 0), 0);
  const ownHits = results.reduce((n, r) => n + (r.leaks ?? []).filter(isOwn).length, 0);
  const head = git(['rev-parse', '--short', 'HEAD']);
  const dirty = git(['status', '--porcelain']);
  const md: string[] = ['# Secret scan report', ''];

  md.push(`- **Run:** ${new Date().toLocaleString('en-GB')} · ${fmt(meta.ms)}`);
  if (head) md.push(`- **Commit:** ${head}${dirty ? ' + uncommitted changes' : ''}`);
  md.push(`- **gitleaks:** ${meta.gitleaks}, default rules${own.length ? ` + ${own.length} own-secret rule(s)` : ''}`);
  md.push(
    own.length
      ? `- **Own secrets searched** (names only, values never shown): ${own.map((s) => `${code(s.name)} (${mdEscape(s.source)})`).join(', ')}`
      : `- **Own secrets searched:** none, ${ENV_FILES.length ? `no secret values in ${ENV_FILES.map(code).join(' / ')}` : 'no env file'}`,
  );

  md.push('', '## Summary', '');
  md.push(
    total
      ? `**❌ ${total} finding(s)**${ownHits ? `, of which **${ownHits} own secret(s)**: real keys outside their env file` : ''}`
      : results.some((r) => r.skipped)
        ? '**✅ No findings** in the scans that ran (one was skipped, see below)'
        : '**✅ Clean:** no findings',
  );
  md.push('', '| Scan | Scanned | Result | Time | Raw report |', '|---|---|---|---|---|');
  for (const r of results) {
    const result = r.skipped ? `⏭ skipped: ${mdEscape(r.skipped)}` : r.leaks?.length ? `❌ ${r.leaks.length} finding(s)` : '✅ clean';
    const raw = r.report ? `[${r.name}.json](${r.name}.json)` : '—';
    md.push(`| ${r.scan} | ${r.target} | ${result} | ${fmt(r.ms)} | ${raw} |`);
  }

  if (total) {
    md.push('', '## Findings');
    for (const r of results.filter((x) => x.leaks?.length)) {
      md.push('', `### ${mdEscape(labelOf(r))} (${r.leaks!.length})`, '');
      const commitCol = r.scan === 'history';
      md.push(`| Kind | Rule | Location |${commitCol ? ' Commit |' : ''} Fingerprint |`, `|---|---|---|${commitCol ? '---|' : ''}---|`);
      // own secrets first: they are the ones that certainly need action
      for (const l of [...r.leaks!].sort((a, b) => Number(isOwn(b)) - Number(isOwn(a)))) {
        const kind = isOwn(l) ? '🔑 **own secret**' : 'rule match';
        const rule = isOwn(l) ? mdEscape(l.Description) : code(l.RuleID);
        const commit = commitCol ? ` ${code(l.Commit?.slice(0, 8) ?? '?')} |` : '';
        md.push(`| ${kind} | ${rule} | ${markdownLocation(r.scan, l, reportPath)} |${commit} ${code(l.Fingerprint)} |`);
      }
    }
    md.push('', '## What to do', '');
    md.push(
      "- **Own secret:** a real key outside its env file. Remove that copy. If it was committed, pushed or shipped in an image, **rotate the key**: removing it doesn't undo the exposure.",
      '- **Rule match:** check it. A false positive goes in `.gitleaksignore`, one fingerprint per line (the Fingerprint column).',
    );
  }

  md.push('', '## Not scanned', '', 'Allowlisted paths, per scan (everything else was scanned):', '');
  // the allowlists are per scan, the same for every image
  for (const r of results.filter((x, i) => !x.skipped && results.findIndex((y) => !y.skipped && y.scan === x.scan) === i)) {
    const lists = ALLOWLISTS[r.scan].filter((a) => a.paths.length || a.files?.length);
    md.push(`- **${r.scan}:**${lists.length ? '' : ' nothing skipped'}`);
    for (const a of lists)
      md.push(
        `  - ${mdEscape(a.description)}${a.rules?.length ? ` (only ${a.rules.map(code).join(', ')})` : ''}: ${[...a.paths, ...(a.files ?? [])].map(code).join(', ')}`,
      );
  }
  md.push('', 'Fingerprints in `.gitleaksignore` are skipped too.', '');
  return md.join('\n');
}

function git(args: string[]): string | undefined {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : undefined;
}

// ---------- main

const version = spawnSync('gitleaks', ['version'], { encoding: 'utf8' });
if (version.status !== 0) {
  console.error('gitleaks not found: install it (https://github.com/gitleaks/gitleaks#installing).');
  process.exit(2);
}
mkdirSync(out, { recursive: true });

// `image` asked for: every image must be there, checked before anything is scanned
if (explicit && scans.includes('image')) {
  const missing = imageNames.filter((n) => !docker(['image', 'inspect', n]).ok);
  if (missing.length) {
    console.error(
      missing.length > 1
        ? `no local images ${missing.map((n) => `"${n}"`).join(', ')}: build them first (scanboard --build, or docker build)`
        : `no local image "${missing[0]}": build it first (scanboard --build, or docker build)`,
    );
    process.exit(2);
  }
}

log(
  `Secret scan · ${scans.join(', ')}${scans.includes('image') ? ` · ${imageNames.length > 1 ? 'images' : 'image'} ${imageNames.join(', ')}` : ''}`,
);
const own = ownSecrets();
log(
  own.length
    ? `  also searching for ${own.length} own secret value(s): ${own.map((s) => `${s.name} (${s.source})`).join(', ')}`
    : `  ${ENV_FILES.length ? `no secret values in ${ENV_FILES.join(' / ')}` : 'no env file'}: default rules only`,
);

const results = jobs.map((job) =>
  step(`Scan ${job.scan}${job.image && imageNames.length > 1 ? ` ${job.image}` : ''}`, () => runScan(job, own)),
);

const reportPath = join(out, 'report.md');
writeFileSync(reportPath, renderMarkdown(results, own, { gitleaks: version.stdout.trim(), ms: elapsed() }, reportPath));
// for `scanboard` (scripts/security.mts): what ran and what it found, with only the fields named here (gitleaks'
// own JSON also carries the matched text, redacted but still not needed)
writeFileSync(
  join(out, 'results.json'),
  JSON.stringify(
    {
      gitleaks: version.stdout.trim(),
      scans: results.map((r) => ({
        scan: r.scan,
        image: r.image,
        target: r.target,
        skipped: r.skipped,
        ms: Math.round(r.ms),
        leaks: r.leaks?.map((l) => ({
          rule: l.RuleID,
          description: l.Description,
          own: isOwn(l),
          file: leakPath(l),
          line: l.StartLine,
          commit: l.Commit || undefined,
          fingerprint: l.Fingerprint,
        })),
      })),
    },
    null,
    2,
  ),
);

console.log('\nResults:');
for (const r of results) {
  const head = `  ${labelOf(r).padEnd(8)}`;
  if (r.skipped) {
    console.log(`${head} skipped (${r.skipped})`);
    continue;
  }
  const leaks = r.leaks ?? [];
  console.log(`${head} ${leaks.length ? `${leaks.length} finding(s)` : 'clean'} (${fmt(r.ms)}) · report: ${r.report}`);
  for (const l of leaks) {
    console.log(`    [${isOwn(l) ? `OWN SECRET: ${l.Description}` : l.RuleID}] ${location(l)}`);
    console.log(`      fingerprint: ${l.Fingerprint}`);
  }
}

const total = results.reduce((n, r) => n + (r.leaks?.length ?? 0), 0);
if (total) {
  console.log(
    '\nAn OWN SECRET finding is a real key outside its .env file: remove it there, and rotate the key if that copy was' +
      ' committed, pushed or shipped. Other findings: check them; a false positive goes in .gitleaksignore (fingerprint).',
  );
}
console.log(`\nReport: ${reportPath}   (Ctrl+Shift+V in VS Code for the preview)\n`);
log(`Done in ${fmt(elapsed())}`);
process.exit(total ? 1 : 0);
