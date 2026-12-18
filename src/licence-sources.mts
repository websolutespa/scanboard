/**
 * Where a production dependency's licence is read (licences.mts judges it): what the lockfile records
 * (package-lock.json, composer.lock), else the installed package (node_modules, a virtual environment's dist-info,
 * the NuGet packages folder), else its registry: the npm registry the project's .npmrc names, PyPI. A published
 * version's licence doesn't change, so a registry's answer is cached for good (<dataDir>/security/licences-cache.json);
 * an unreachable registry is a problem, its packages not checked, never allowed.
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import type { DotnetListReport } from './dotnet.mjs';
import {
  nuspecLicence,
  npmLicence,
  parseMetadata,
  pythonLicence,
  composerLicence,
  type Ecosystem,
  type PackageLicence,
} from './licences.mjs';
import { bunProduction, npmProduction, pnpmProduction, yarnProduction, type Manifest } from './node-lock.mjs';
import type { PackageLock } from './npm.mjs';
import { normalizeName, type Pinned } from './python.mjs';

const read = (path: string) => {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return undefined;
  }
};
const splitId = (id: string): [string, string] => {
  const at = id.lastIndexOf('@');
  return [id.slice(0, at), id.slice(at + 1)];
};

// ---------- the production dependencies, from the lockfile

export const NODE_LOCKFILES = ['pnpm-lock.yaml', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'bun.lock', 'bun.lockb'];

/** A node project's production packages, from its lockfile; package-lock.json's licences with them. */
export function nodeProduction(dir: string, manifests: () => Manifest[]): { packages: PackageLicence[]; lockfile: string } | string {
  const lockfile = NODE_LOCKFILES.find((f) => existsSync(join(dir, f)));
  if (!lockfile) return 'no lockfile, so the production dependencies are unknown';
  if (lockfile === 'bun.lockb')
    return 'bun.lockb is binary, so the production dependencies are unknown (bun install --save-text-lockfile writes bun.lock)';
  const text = read(join(dir, lockfile));
  let prod: Set<string> | undefined;
  const licences = new Map<string, { licence?: string; missing?: string }>();
  try {
    if (text === undefined) prod = undefined;
    else if (lockfile === 'pnpm-lock.yaml') prod = pnpmProduction(text);
    else if (lockfile === 'yarn.lock') prod = yarnProduction(text, manifests());
    else if (lockfile === 'bun.lock') prod = bunProduction(text);
    else {
      const lock = JSON.parse(text) as PackageLock & { packages?: Record<string, { version?: string; license?: unknown }> };
      prod = npmProduction(lock);
      for (const [path, entry] of Object.entries(lock.packages ?? {})) {
        const name = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
        if (path.includes('node_modules/') && entry.version && entry.license !== undefined)
          licences.set(`${name}@${entry.version}`, npmLicence(entry));
      }
    }
  } catch {
    prod = undefined;
  }
  if (!prod) return `${lockfile} can't be read for the production dependencies`;
  const packages = [...prod].map((id): PackageLicence => {
    const [name, version] = splitId(id);
    const l = licences.get(id);
    return { ecosystem: 'npm', name, version, ...(l?.licence ? { licence: l.licence, source: lockfile } : {}) };
  });
  return { packages, lockfile };
}

/** A php project's production packages (composer.lock's "packages", not "packages-dev"), with their licences. */
export function phpProduction(dir: string): PackageLicence[] | string {
  const text = read(join(dir, 'composer.lock'));
  if (text === undefined) return 'no composer.lock, so the production dependencies are unknown';
  let lock: { packages?: { name?: string; version?: string; license?: unknown }[] };
  try {
    lock = JSON.parse(text) as typeof lock;
  } catch {
    return "composer.lock can't be read";
  }
  return (lock.packages ?? [])
    .filter((p) => p.name && p.version)
    .map((p) => {
      const l = composerLicence(p.license);
      return {
        ecosystem: 'composer',
        name: p.name!,
        version: p.version!,
        ...(l.licence ? { licence: l.licence, source: 'composer.lock' } : { missing: l.missing }),
      };
    });
}

export const pythonProduction = (prod: Pinned[]): PackageLicence[] =>
  [...new Map(prod.map((p) => [`${normalizeName(p.name)}@${p.version}`, p])).values()].map((p) => ({
    ecosystem: 'pypi',
    name: p.name,
    version: p.version,
  }));

/** The packages `dotnet list package --include-transitive` resolves for the projects that aren't tests. */
export function dotnetProduction(report: DotnetListReport, isTest: (projectFile: string) => boolean): PackageLicence[] {
  const seen = new Map<string, PackageLicence>();
  for (const p of report.projects) {
    if (isTest(p.path)) continue;
    for (const f of p.frameworks ?? [])
      for (const pkg of [...(f.topLevelPackages ?? []), ...(f.transitivePackages ?? [])]) {
        if (!pkg.resolvedVersion) continue;
        seen.set(`${pkg.id.toLowerCase()}@${pkg.resolvedVersion}`, { ecosystem: 'nuget', name: pkg.id, version: pkg.resolvedVersion });
      }
  }
  return [...seen.values()];
}

// ---------- installed packages

/** node_modules from the project's folder up to the repository's root: hoisted, or in pnpm's store. */
function installedNpm(dir: string, root: string): (name: string, version: string) => { licence?: string; missing?: string } | undefined {
  const folders: string[] = [];
  for (let d = dir; ; d = dirname(d)) {
    if (existsSync(join(d, 'node_modules'))) folders.push(join(d, 'node_modules'));
    if (!relative(root, d) || d === dirname(d)) break;
  }
  const stores = new Map<string, string[]>();
  const store = (nm: string) => {
    if (!stores.has(nm))
      try {
        stores.set(nm, readdirSync(join(nm, '.pnpm')));
      } catch {
        stores.set(nm, []);
      }
    return stores.get(nm)!;
  };
  const manifestOf = (file: string, version: string) => {
    const text = read(file);
    if (text === undefined) return undefined;
    try {
      const m = JSON.parse(text) as { version?: string; license?: unknown; licenses?: unknown };
      return m.version === version ? npmLicence(m) : undefined;
    } catch {
      return undefined;
    }
  };
  return (name, version) => {
    for (const nm of folders) {
      const hoisted = manifestOf(join(nm, name, 'package.json'), version);
      if (hoisted) return hoisted;
      const prefix = `${name.replace('/', '+')}@${version}`;
      for (const entry of store(nm).filter((e) => e === prefix || e.startsWith(`${prefix}_`) || e.startsWith(`${prefix}(`))) {
        const found = manifestOf(join(nm, '.pnpm', entry, 'node_modules', name, 'package.json'), version);
        if (found) return found;
      }
    }
    return undefined;
  };
}

/** A virtual environment's site-packages (.venv or venv in the project's folder): each dist-info's METADATA. */
function installedPython(dir: string): (name: string, version: string) => { licence?: string; missing?: string } | undefined {
  const sites: string[] = [];
  for (const venv of ['.venv', 'venv']) {
    const windows = join(dir, venv, 'Lib', 'site-packages');
    if (existsSync(windows)) sites.push(windows);
    try {
      for (const py of readdirSync(join(dir, venv, 'lib')).filter((d) => d.startsWith('python')))
        sites.push(join(dir, venv, 'lib', py, 'site-packages'));
    } catch {
      // no lib/: a Windows venv, or none
    }
  }
  const infos = sites.flatMap((s) => {
    try {
      return readdirSync(s)
        .filter((d) => d.endsWith('.dist-info'))
        .map((d) => {
          // <name>-<version>.dist-info: the name never has a "-" (it's written with "_")
          const stem = d.slice(0, -'.dist-info'.length);
          return { site: s, d, name: normalizeName(stem.slice(0, stem.lastIndexOf('-'))), version: stem.slice(stem.lastIndexOf('-') + 1) };
        });
    } catch {
      return [];
    }
  });
  return (name, version) => {
    const info = infos.find((i) => i.name === normalizeName(name) && i.version === version);
    const text = info && read(join(info.site, info.d, 'METADATA'));
    return text === undefined || !info ? undefined : pythonLicence(parseMetadata(text));
  };
}

/** NuGet's global packages folder (NUGET_PACKAGES, else ~/.nuget/packages): each version's .nuspec, after a restore. */
function installedNuget(): (name: string, version: string) => { licence?: string; missing?: string } | undefined {
  const folder = process.env.NUGET_PACKAGES || join(homedir(), '.nuget', 'packages');
  return (name, version) => {
    const id = name.toLowerCase();
    const text = read(join(folder, id, version.toLowerCase(), `${id}.nuspec`));
    return text === undefined ? undefined : nuspecLicence(text);
  };
}

/** Fills in, from the installed packages, the licences the lockfile didn't record. */
export function fromInstalled(packages: PackageLicence[], dir: string, root: string): void {
  const lookups: Partial<Record<Ecosystem, [string, ReturnType<typeof installedNpm>]>> = {};
  const lookup = (e: Ecosystem) => {
    if (e === 'composer') return undefined;
    lookups[e] ??=
      e === 'npm'
        ? ['node_modules', installedNpm(dir, root)]
        : e === 'pypi'
          ? ['the virtual environment', installedPython(dir)]
          : ['the NuGet packages folder', installedNuget()];
    return lookups[e];
  };
  for (const p of packages) {
    if (p.licence) continue;
    const l = lookup(p.ecosystem);
    const found = l?.[1](p.name, p.version);
    if (!found) continue;
    if (found.licence) Object.assign(p, { licence: found.licence, source: l![0], missing: undefined });
    else p.missing = found.missing;
  }
}

// ---------- registries

/** The npm registry for a package: the project's .npmrc (then the root's), by scope; else npm's own. */
export function npmRegistries(dir: string, root: string): (name: string) => string {
  const settings = new Map<string, string>();
  for (const d of [root, dir]) {
    for (const line of (read(join(d, '.npmrc')) ?? '').split(/\r?\n/)) {
      const m = /^\s*((?:@[\w.-]+:)?registry)\s*=\s*(\S+)\s*$/.exec(line);
      if (m && !m[2].includes('${')) settings.set(m[1], m[2].replace(/\/+$/, ''));
    }
  }
  return (name) => {
    const scope = name.startsWith('@') ? name.slice(0, name.indexOf('/')) : undefined;
    return (scope && settings.get(`${scope}:registry`)) || settings.get('registry') || 'https://registry.npmjs.org';
  };
}

/** A registry's answer; licence '' when it has none (cached as such, so it isn't asked again). */
type Answer = { licence?: string; missing?: string };
type Cache = Record<string, Answer>;

/**
 * Asks the registries for the licences still missing (npm's version document, PyPI's release JSON), eight at a time.
 * Answers are cached for good; a package the registry doesn't know is missing ("not in the registry"); an unreachable
 * registry leaves its packages without a verdict, returned as the problem.
 */
export async function fromRegistries(
  packages: PackageLicence[],
  o: { cacheFile: string; npmRegistry: (name: string) => string; fetchImpl?: typeof fetch },
): Promise<{ unreachable: PackageLicence[]; problem?: string }> {
  const fetchImpl = o.fetchImpl ?? fetch;
  let cache: Cache = {};
  try {
    cache = JSON.parse(readFileSync(o.cacheFile, 'utf8')) as Cache;
  } catch {
    // none yet, or unreadable: asked again
  }
  const keyOf = (p: PackageLicence) => `${p.ecosystem}:${p.ecosystem === 'pypi' ? normalizeName(p.name) : p.name}@${p.version}`;
  const todo = packages.filter((p) => !p.licence && (p.ecosystem === 'npm' || p.ecosystem === 'pypi'));
  const unreachable: PackageLicence[] = [];
  const problems = new Set<string>();
  let changed = false;
  const ask = async (p: PackageLicence): Promise<void> => {
    const hit = cache[keyOf(p)];
    const answer: Answer | undefined = hit ?? (await askRegistry(p));
    if (!answer) return;
    if (!hit && answer.licence !== undefined) {
      cache[keyOf(p)] = answer;
      changed = true;
    }
    if (answer.licence)
      Object.assign(p, { licence: answer.licence, source: p.ecosystem === 'npm' ? 'the npm registry' : 'PyPI', missing: undefined });
    else p.missing = answer.missing;
  };
  const askRegistry = async (p: PackageLicence): Promise<Answer | undefined> => {
    const base = p.ecosystem === 'npm' ? o.npmRegistry(p.name) : 'https://pypi.org/pypi';
    const url =
      p.ecosystem === 'npm'
        ? `${base}/${p.name.startsWith('@') ? `@${encodeURIComponent(p.name.slice(1))}` : encodeURIComponent(p.name)}/${encodeURIComponent(p.version)}`
        : `${base}/${encodeURIComponent(p.name)}/${encodeURIComponent(p.version)}/json`;
    const host = new URL(url).host;
    try {
      const r = await fetchImpl(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(20_000) });
      if (r.status === 404) return { missing: `not in ${host} (a private package?)` };
      if (!r.ok) return { missing: `${host} answered ${r.status}` };
      const doc = (await r.json()) as Record<string, unknown>;
      if (p.ecosystem === 'npm') {
        const l = npmLicence(doc);
        return l.licence ? l : { licence: '', missing: l.missing ?? 'no licence in the registry' };
      }
      const info = (doc.info ?? {}) as { license_expression?: string | null; license?: string | null; classifiers?: string[] };
      const l = pythonLicence({ expression: info.license_expression, license: info.license, classifiers: info.classifiers });
      return l.licence ? l : { licence: '', missing: l.missing ?? 'no licence on PyPI' };
    } catch (e) {
      unreachable.push(p);
      problems.add(`${host} unreachable (${(e as { cause?: { code?: string } }).cause?.code ?? (e as Error).message})`);
      return undefined;
    }
  };
  for (let i = 0; i < todo.length; i += 8) await Promise.all(todo.slice(i, i + 8).map(ask));
  if (changed)
    try {
      writeFileSync(o.cacheFile, JSON.stringify(cache));
    } catch {
      // not cached: asked again next time
    }
  return {
    unreachable,
    ...(problems.size ? { problem: `${[...problems].join(', ')}: the licences of ${unreachable.length} package(s) not checked` } : {}),
  };
}
