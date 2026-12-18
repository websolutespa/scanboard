/**
 * The production packages of a node project, from its lockfile: everything its own dependencies and
 * optionalDependencies reach, not what only dev dependencies pull in. For the SBOM (sbom.mts): syft gets this right
 * only for package-lock.json, which marks dev packages itself; from pnpm-lock.yaml, yarn.lock and bun.lock it keeps
 * what a dev dependency pulls in.
 *
 * - package-lock.json (npm-shrinkwrap.json): its `dev` flags.
 * - pnpm-lock.yaml (v6 and v9): from each importer's dependencies and optionalDependencies through `snapshots` (v9)
 *   or `packages` (v6).
 * - yarn.lock, yarn 1 and 2+: from the manifests' dependencies (the root's and each workspace's: yarn 2+'s workspace
 *   entry lists dev dependencies with the others), through the entries their descriptors (`name@range`) name.
 * - bun.lock: from each workspace's dependencies, through `packages`, resolving a name the way node_modules does
 *   (`express/debug`, then `debug`).
 *
 * Each returns `name@version` strings, or undefined when the lockfile can't be read that way. Pure, tested in
 * test/node-lock.test.ts on lockfiles of one project made by each package manager (test/samples/devdep/).
 */
import { parseBunLock, type BunLock } from './bun.mjs';
import type { PackageLock } from './npm.mjs';
import { before } from './text.mjs';

export interface Manifest {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

const prodDeps = (m: Manifest) => Object.entries({ ...m.dependencies, ...m.optionalDependencies });
const unquote = (s: string) => s.trim().replace(/^(["'])(.*)\1$/, '$2');
const indentOf = (line: string) => line.length - line.trimStart().length;

/** Breadth-first from `roots` through `next`; `label` names what's reached (undefined: not a package). */
function reach<T>(roots: T[], next: (n: T) => T[], key: (n: T) => string, label: (n: T) => string | undefined): Set<string> {
  const seen = new Set<string>();
  const out = new Set<string>();
  const queue = [...roots];
  while (queue.length) {
    const n = queue.shift()!;
    const k = key(n);
    if (seen.has(k)) continue;
    seen.add(k);
    const l = label(n);
    if (l) out.add(l);
    queue.push(...next(n));
  }
  return out;
}

// ---------- package-lock.json

export function npmProduction(lock: PackageLock): Set<string> {
  const out = new Set<string>();
  for (const [path, entry] of Object.entries(lock.packages ?? {})) {
    const e = entry as { version?: string; dev?: boolean; link?: boolean; name?: string };
    // the root, and workspaces' sources ("packages/a": its node_modules/a is a link)
    if (!path.includes('node_modules/') || e.dev || e.link || !e.version) continue;
    const name = e.name ?? path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
    out.add(`${name}@${e.version}`);
  }
  return out;
}

// ---------- pnpm-lock.yaml

/** "react-dom@18.2.0(react@18.2.0)" or "/@scope/a@1.0.0" → [name, version] */
export function pnpmId(key: string): [string, string] {
  const base = before(key.replace(/^\//, ''), '(');
  const at = base.lastIndexOf('@');
  return at > 0 ? [base.slice(0, at), base.slice(at + 1)] : [base, ''];
}

export function pnpmProduction(lock: string): Set<string> | undefined {
  const roots: string[] = [];
  const graph = new Map<string, string[]>();
  let section = '';
  let importerField = '';
  let rootName = '';
  let entry = '';
  let entryField = '';
  for (const raw of lock.split(/\r?\n/)) {
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = indentOf(raw);
    const line = raw.trim();
    if (indent === 0) {
      section = before(line, ':');
      continue;
    }
    // pnpm 8's lockfile v6 without workspaces: the project's dependencies at the top level
    if ((section === 'dependencies' || section === 'optionalDependencies') && indent === 2) rootName = unquote(line.replace(/:\s*$/, ''));
    else if ((section === 'dependencies' || section === 'optionalDependencies') && indent === 4 && line.startsWith('version:')) {
      const version = unquote(line.slice('version:'.length));
      if (rootName && !version.startsWith('link:')) roots.push(`${rootName}@${version}`);
    } else if (section === 'importers') {
      if (indent === 4) importerField = line.replace(/:$/, '');
      else if (indent === 6 && /^(dependencies|optionalDependencies)$/.test(importerField)) rootName = unquote(line.replace(/:\s*$/, ''));
      else if (indent === 6) rootName = '';
      else if (indent === 8 && rootName && line.startsWith('version:')) {
        const version = unquote(line.slice('version:'.length));
        // a workspace link: that importer's own dependencies are roots already
        if (!version.startsWith('link:')) roots.push(`${rootName}@${version}`);
      }
    } else if (section === 'snapshots' || section === 'packages') {
      if (indent === 2) {
        entry = unquote(line.replace(/:\s*$/, '')).replace(/^\//, '');
        entryField = '';
        if (section === 'snapshots' || !graph.has(entry)) graph.set(entry, graph.get(entry) ?? []);
      } else if (indent === 4) entryField = before(line, ':');
      else if (indent === 6 && /^(dependencies|optionalDependencies)$/.test(entryField)) {
        const m = /^('[^']+'|"[^"]+"|[^:\s]+):(.+)$/.exec(line);
        if (m) {
          const version = unquote(m[2]);
          if (!version.startsWith('link:')) graph.get(entry)!.push(`${unquote(m[1])}@${version}`);
        }
      }
    }
  }
  if (!graph.size) return undefined;
  return reach(
    roots,
    (id) => graph.get(id) ?? [],
    (id) => id,
    (id) => {
      const [name, version] = pnpmId(id);
      return version ? `${name}@${version}` : undefined;
    },
  );
}

// ---------- yarn.lock (1 and 2+)

interface YarnEntry {
  name: string;
  version: string;
  deps: string[];
}

/** descriptor → entry; a key line lists every descriptor ("a@^1.0.0", "a@^1.1.0" or "a@npm:^1.0.0, a@npm:^1.1.0") */
function yarnEntries(lock: string): Map<string, YarnEntry> {
  const entries = new Map<string, YarnEntry>();
  const berry = /^__metadata:/m.test(lock);
  let current: YarnEntry | undefined;
  let inDeps = false;
  for (const raw of lock.split(/\r?\n/)) {
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = indentOf(raw);
    const line = raw.trim();
    if (indent === 0) {
      // yarn 1 quotes each descriptor, yarn 2+ the whole list
      const descriptors = line
        .replace(/:\s*$/, '')
        .split(/,\s*/)
        .map((d) => d.replace(/^["']|["']$/g, '').trim())
        .filter((d) => d && d !== '__metadata');
      current = descriptors.length ? { name: '', version: '', deps: [] } : undefined;
      inDeps = false;
      if (current) {
        const at = descriptors[0].indexOf('@', 1);
        current.name = at > 0 ? descriptors[0].slice(0, at) : descriptors[0];
        for (const d of descriptors) entries.set(d, current);
      }
    } else if (current && indent === 2) {
      inDeps = /^(dependencies|optionalDependencies):\s*$/.test(line);
      const v = /^version:?\s(.+)$/.exec(line);
      if (v) current.version = unquote(v[1]);
    } else if (current && inDeps && indent === 4) {
      // yarn 1: `ms "2.0.0"`; yarn 2+: `ms: "npm:2.0.0"`
      const m = berry ? /^("[^"]+"|[^:\s]+):(.+)$/.exec(line) : /^("[^"]+"|\S+)\s(.+)$/.exec(line);
      if (m) current.deps.push(`${unquote(m[1])}@${unquote(m[2])}`);
    }
  }
  return entries;
}

/** `manifests`: the root's package.json and each workspace's (yarn.lock doesn't tell their dev dependencies apart) */
export function yarnProduction(lock: string, manifests: Manifest[]): Set<string> | undefined {
  const entries = yarnEntries(lock);
  if (!entries.size) return undefined;
  const berry = /^__metadata:/m.test(lock);
  // yarn 2+ writes a plain range as npm:<range> in its descriptors
  const descriptor = (name: string, range: string) => `${name}@${berry && !/^[a-z]+:/.test(range) ? `npm:${range}` : range}`;
  const roots = manifests.flatMap((m) => prodDeps(m).map(([name, range]) => descriptor(name, range)));
  return reach(
    roots.filter((d) => entries.has(d)),
    (d) => entries.get(d)!.deps.filter((x) => entries.has(x)),
    (d) => {
      const e = entries.get(d)!;
      return `${e.name}@${e.version}`;
    },
    (d) => {
      const e = entries.get(d)!;
      // workspaces (yarn 2+'s 0.0.0-use.local) are the project, not a package
      return e.version && !e.version.includes('use.local') ? `${e.name}@${e.version}` : undefined;
    },
  );
}

// ---------- bun.lock

/** "express/@scope/a/debug" → ["express", "@scope/a", "debug"] */
function segments(path: string): string[] {
  const parts = path.split('/').filter(Boolean);
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++)
    out.push(parts[i].startsWith('@') && i + 1 < parts.length ? `${parts[i]}/${parts[++i]}` : parts[i]);
  return out;
}

export function bunProduction(lockText: string | BunLock): Set<string> | undefined {
  let lock: BunLock;
  try {
    lock = typeof lockText === 'string' ? parseBunLock(lockText) : lockText;
  } catch {
    return undefined;
  }
  const packages = lock.packages ?? {};
  if (!Object.keys(packages).length) return undefined;
  /** where `name`, required from the package at `from`, resolves: the nearest node_modules up */
  const resolve = (from: string[], name: string): string | undefined => {
    for (let i = from.length; i >= 0; i--) {
      const key = [...from.slice(0, i), name].join('/');
      if (packages[key]) return key;
    }
    return undefined;
  };
  const roots: string[] = [];
  for (const ws of Object.values(lock.workspaces ?? {}))
    for (const [name] of prodDeps(ws as Manifest)) {
      const key = resolve(ws.name ? [ws.name] : [], name);
      if (key) roots.push(key);
    }
  return reach(
    roots,
    (key) => {
      const meta = packages[key].find((x, i) => i > 0 && typeof x === 'object' && x !== null && !Array.isArray(x)) as Manifest | undefined;
      return prodDeps(meta ?? {})
        .map(([name]) => resolve(segments(key), name))
        .filter((k): k is string => !!k);
    },
    (key) => key,
    (key) => {
      const id = packages[key][0];
      return id.includes('@workspace:') ? undefined : id;
    },
  );
}
