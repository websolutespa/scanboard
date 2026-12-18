/**
 * `scanboard sbom`: a CycloneDX SBOM of each project's production dependencies (src/sbom.mts), written to
 * <dataDir>/sbom/<type>-<folder>.cdx.json, or to --out.
 *
 *   scanboard sbom                 # every project
 *   scanboard sbom --out sbom/     # somewhere else (relative to the repository root)
 *
 * Not a check: it finds nothing, it lists. Node, Python and PHP projects need Docker (syft runs in it, without the
 * network); Python projects with uv.lock need uv (its production export); .NET projects the .NET SDK (a restore).
 * Exit code: 0 every SBOM written · 2 one couldn't be (the others are still written).
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { loadProjectOrExit, nodeManifests, projectDir, repositoryFiles, type ProjectSpec } from './config.mjs';
import { isTestProject, type DotnetListReport } from './dotnet.mjs';
import { bunProduction, npmProduction, pnpmProduction, yarnProduction } from './node-lock.mjs';
import type { PackageLock } from './npm.mjs';
import { isDevRequirements, normalizeName, parsePinned, parsePipfileLock } from './python.mjs';
import {
  checkBom,
  dotnetBom,
  finishBom,
  locationsOf,
  SPEC_VERSION,
  subjectOf,
  SYFT_CATALOGERS,
  SYFT_IMAGE,
  wordpressBom,
  type CdxBom,
  type CdxComponent,
} from './sbom.mjs';
import { siteSummary, wordpressSite } from './wordpress.mjs';

const USAGE = `Usage: scanboard sbom [--out <folder>]

  A CycloneDX ${SPEC_VERSION} SBOM of each project's production dependencies, from its lockfile.
  --out <folder>   where to write them (default: <dataDir>/sbom)
  -h, --help`;

let opts: { out?: string; help?: boolean };
try {
  opts = parseArgs({ args: process.argv.slice(3), options: { out: { type: 'string' }, help: { type: 'boolean', short: 'h' } } }).values;
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (opts.help) {
  console.log(USAGE);
  process.exit(0);
}

const project = loadProjectOrExit();
const { root } = project;
const outDir = opts.out ? resolve(root, opts.out) : join(project.dirs.data, 'sbom');
const scanboardVersion = (JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')) as { version: string }).version;
const now = new Date();
const tail = (s: string, lines = 5) => s.split(/\r?\n/).filter(Boolean).slice(-lines).join(' / ');
const run = (cmd: string, args: string[], cwd = root) => {
  const r = spawnSync(cmd, args, { cwd, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, windowsHide: true });
  return { status: r.status, out: r.stdout ?? '', err: (r.stderr || r.error?.message || '').trim() };
};
const read = (path: string) => {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return undefined;
  }
};

/** syft on the project's folder, its lockfile cataloger only, no network; node_modules, vendor and venvs skipped */
function syft(p: keyof typeof SYFT_CATALOGERS, dir: string): CdxBom | string {
  const r = run('docker', [
    'run',
    '--rm',
    '--network',
    'none',
    '--mount',
    `type=bind,source=${dir},target=/src,readonly`,
    '-e',
    'SYFT_CHECK_FOR_APP_UPDATE=false',
    SYFT_IMAGE,
    'scan',
    'dir:/src',
    '--override-default-catalogers',
    SYFT_CATALOGERS[p],
    ...['node_modules', 'vendor', '.venv', 'venv'].flatMap((d) => ['--exclude', `./**/${d}/**`]),
    '--output',
    `cyclonedx-json@${SPEC_VERSION}`,
    '--quiet',
  ]);
  if (r.status !== 0) return `syft failed (exit ${r.status}): ${tail(r.err || r.out)}`;
  let parsed: unknown;
  try {
    parsed = JSON.parse(r.out);
  } catch {
    return `syft gave no SBOM: ${tail(r.err || r.out)}`;
  }
  return checkBom(parsed);
}

/** Python's production packages, by normalized name; undefined: keep syft's list as it is (with a warning). */
function pythonProduction(dir: string): { keep: (c: CdxComponent) => boolean; source: string } | string {
  if (existsSync(join(dir, 'uv.lock'))) {
    const r = run(
      'uv',
      [
        'export',
        '--frozen',
        '--no-hashes',
        '--no-emit-project',
        '--no-header',
        '--no-annotate',
        '--format',
        'requirements-txt',
        '--no-default-groups',
      ],
      dir,
    );
    if (r.status !== 0) return `uv export failed, so dev dependencies can't be told apart (${tail(r.err || r.out) || 'uv not found'})`;
    const names = new Set(parsePinned(r.out).map((x) => normalizeName(x.name)));
    return { keep: (c) => names.has(normalizeName(c.name)), source: "uv.lock's production export" };
  }
  const pipfile = read(join(dir, 'Pipfile.lock'));
  if (pipfile !== undefined) {
    const names = new Set(parsePipfileLock(pipfile).prod.map((x) => normalizeName(x.name)));
    return { keep: (c) => names.has(normalizeName(c.name)), source: "Pipfile.lock's default section" };
  }
  // requirements files: what's only in dev ones (requirements-dev.txt, requirements/test.txt…) is out
  return {
    keep: (c) => locationsOf(c).some((l) => !isDevRequirements(l)),
    source: 'the requirements files that are not dev ones; only their pinned (==) entries: lock them for the rest',
  };
}

/** A node project's production packages (node-lock.mts), from the lockfile its package manager wrote. */
function nodeProduction(dir: string): { keep: (c: CdxComponent) => boolean; source: string } | string {
  const lockFile = ['pnpm-lock.yaml', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'bun.lock', 'bun.lockb'].find((f) =>
    existsSync(join(dir, f)),
  );
  if (!lockFile) return 'no lockfile';
  const text = lockFile === 'bun.lockb' ? undefined : read(join(dir, lockFile));
  let prod: Set<string> | undefined;
  try {
    if (text === undefined) prod = undefined;
    else if (lockFile === 'pnpm-lock.yaml') prod = pnpmProduction(text);
    else if (lockFile === 'yarn.lock') prod = yarnProduction(text, nodeManifests(dir));
    else if (lockFile === 'bun.lock') prod = bunProduction(text);
    else prod = npmProduction(JSON.parse(text) as PackageLock);
  } catch {
    prod = undefined;
  }
  if (!prod)
    return `${lockFile} can't be read for them${lockFile === 'bun.lockb' ? ' (bun install --save-text-lockfile writes bun.lock)' : ''}`;
  const names = prod;
  return { keep: (c) => names.has(`${c.name}@${c.version}`), source: lockFile };
}

function sbomOf(p: ProjectSpec): { bom: CdxBom; note?: string } | string {
  const dir = join(root, projectDir(p));
  const fallback = basename(p.path === '.' ? root : p.path).replace(/\.(slnx?|(cs|fs|vb)proj)$/, '');
  if (p.type === 'dotnet') {
    process.env.DOTNET_CLI_TELEMETRY_OPTOUT ??= '1';
    process.env.DOTNET_NOLOGO ??= '1';
    const path = join(root, p.path);
    const restore = run('dotnet', ['restore', path]);
    if (restore.status === null) return 'the .NET SDK (dotnet) not found: https://dotnet.microsoft.com/download';
    if (restore.status !== 0) return `dotnet restore failed (exit ${restore.status}): ${tail(restore.out || restore.err)}`;
    const list = run('dotnet', ['list', path, 'package', '--include-transitive', '--format', 'json']);
    let report: DotnetListReport;
    try {
      report = JSON.parse(list.out) as DotnetListReport;
    } catch {
      return `dotnet list package gave no report (exit ${list.status}): ${tail(list.err || list.out)}`;
    }
    const isTest = (file: string) => isTestProject(read(file) ?? '');
    return { bom: dotnetBom(report, isTest, subjectOf('dotnet', undefined, fallback), { scanboardVersion, now }) };
  }
  if (p.type === 'wordpress') {
    const files = repositoryFiles(root).map((f) => f.replace(/\\/g, '/'));
    const site = wordpressSite(projectDir(p), files, (f) => read(join(root, f)));
    return { bom: wordpressBom(site, subjectOf('wordpress', undefined, fallback), { scanboardVersion, now }), note: siteSummary(site) };
  }
  const manifest = { node: 'package.json', php: 'composer.json', python: 'pyproject.toml' }[p.type];
  const subject = subjectOf(p.type, read(join(dir, manifest)), fallback);
  const bom = syft(p.type, dir);
  if (typeof bom === 'string') return bom;
  if (p.type === 'php') return { bom: finishBom(bom, subject, { scanboardVersion, now }) };
  const prod = p.type === 'node' ? nodeProduction(dir) : pythonProduction(dir);
  if (typeof prod === 'string') return { bom: finishBom(bom, subject, { scanboardVersion, now }), note: `with dev dependencies: ${prod}` };
  return { bom: finishBom(bom, subject, { keep: prod.keep, scanboardVersion, now }), note: `production per ${prod.source}` };
}

if (!project.projects.length) {
  console.error('No project to describe: none detected, and "projects" in scanboard.json lists none.');
  process.exit(2);
}
mkdirSync(outDir, { recursive: true });
let failed = false;
for (const p of project.projects) {
  const label = `${p.type} ${p.path}`;
  const result = sbomOf(p);
  if (typeof result === 'string') {
    failed = true;
    console.error(`✖ ${label}: ${result}`);
    continue;
  }
  const slug = p.path === '.' ? 'root' : p.path.replace(/[^\w.-]+/g, '-');
  const file = join(outDir, `${p.type}-${slug}.cdx.json`);
  writeFileSync(file, `${JSON.stringify(result.bom, null, 2)}\n`);
  const count = result.bom.components?.length ?? 0;
  console.log(`✔ ${label}: ${count} component${count === 1 ? '' : 's'}${result.note ? ` (${result.note})` : ''} → ${relative(root, file)}`);
}
process.exit(failed ? 2 : 0);
