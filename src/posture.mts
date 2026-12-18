/**
 * The install posture of a node project, part of the audit check: how its package manager is set up against the
 * attacks on npm now (a malicious release of a real package, run by its install script within hours of publishing),
 * and where its lockfile takes packages from. Deterministic and local: the project's own files, no tool, no network.
 *
 * - Install scripts: whether every dependency's install scripts run, or only the ones an allowlist approves. What
 *   the package manager does by default depends on its version: pnpm 10, Yarn 4.14 and npm 12 block them, bun only
 *   runs those on its list.
 * - Minimum release age: whether a release published minutes ago can be installed, where the package manager has
 *   the setting (npm 11.10, pnpm 10.16, Yarn 4.10, bun 1.3; on by default from pnpm 11 and Yarn 4.15).
 * - The lockfile: dependencies from git or a tarball URL, registry packages without an integrity hash, packages from
 *   a host the project doesn't configure as a registry.
 *
 * A setting the package manager's version doesn't have is no finding. The version is the one the project declares
 * (`packageManager`, `devEngines.packageManager`), else the one that ran the audit; with neither, the settings
 * aren't judged (the lockfile still is). Only the repository's files are read: a setting in the user's own
 * ~/.npmrc or an environment variable holds on one machine, not on every clone or in CI.
 *
 * Pure: tested in test/posture.test.ts on lockfiles made by each package manager (test/samples/posture/).
 */
import { parseBunLock } from './bun.mjs';
import { bunProduction, npmProduction, pnpmId, pnpmProduction, yarnProduction, type Manifest } from './node-lock.mjs';
import type { PackageLock } from './npm.mjs';
import { before } from './text.mjs';

export type Pm = 'npm' | 'pnpm' | 'yarn' | 'bun';
export type PostureRule = 'install-scripts' | 'release-age' | 'git' | 'tarball' | 'integrity' | 'registry-host';

/** What's wrong, for fromPosture (findings.mts) to make a finding of. */
export interface PostureProblem {
  rule: PostureRule;
  severity: 'medium' | 'low' | 'note';
  title: string;
  fix: string;
  /** the project's file it's in, relative to the project: the setting's or the lockfile */
  file: string;
  line?: number;
  details: string;
  /** what tells one finding of this rule from another in the same project (registry-host: the host) */
  key?: string;
}

// ---------- versions

const parse = (v: string) => (/^v?(\d+)\.(\d+)\.(\d+)/.exec(v.trim()) ?? []).slice(1).map(Number);

/** a ≥ b, "x.y.z" each */
export function atLeast(a: string, b: string): boolean {
  const [x, y] = [parse(a), parse(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return true;
}

/** The version of `pm` the project declares: `packageManager` ("pnpm@10.12.1+sha512…"), or an exact `devEngines` one. */
export function declaredVersion(pkg: Record<string, unknown> | undefined, pm: Pm): string | undefined {
  const exact = (v: unknown) => (typeof v === 'string' && /^\d+\.\d+\.\d+/.test(v) ? /^\d+\.\d+\.\d+/.exec(v)![0] : undefined);
  const field = typeof pkg?.packageManager === 'string' ? /^([a-z]+)@(.+)$/.exec(pkg.packageManager) : null;
  if (field && field[1] === pm && exact(field[2])) return exact(field[2]);
  const dev = (pkg?.devEngines as { packageManager?: unknown } | undefined)?.packageManager;
  for (const d of Array.isArray(dev) ? dev : [dev]) {
    const entry = d as { name?: unknown; version?: unknown } | undefined;
    if (entry?.name === pm && exact(entry.version)) return exact(entry.version);
  }
  return undefined;
}

// ---------- the settings files

/** .npmrc and yarn 1's .yarnrc: `key=value` (`key value` in .yarnrc), lower-cased keys, `#` and `;` comments. */
export function iniValues(text: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const raw of (text ?? '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const m = /^"?([^"=\s]+)"?\s*(?:=|\s)\s*(.*)$/.exec(line);
    if (m) out.set(m[1].replace(/^--/, '').toLowerCase(), m[2].trim().replace(/^(["'])(.*)\1$/, '$2'));
  }
  return out;
}

/**
 * A YAML file's top-level keys (pnpm-workspace.yaml, .yarnrc.yml): a scalar's value, or for a block (a map or a
 * list under the key) its lines, as written.
 */
export function yamlTop(text: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  let block = '';
  for (const raw of (text ?? '').replace(/^\uFEFF/, '').split(/\r?\n/)) {
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    if (/^\S/.test(raw)) {
      const m = /^(["']?)([^"':]+)\1\s*:\s*(.*)$/.exec(raw);
      block = m && !m[3].replace(/\s+#.*$/, '') ? m[2] : '';
      if (m)
        out.set(
          m[2],
          m[3]
            .replace(/\s+#.*$/, '')
            .trim()
            .replace(/^(["'])(.*)\1$/, '$2'),
        );
    } else if (block) out.set(block, `${out.get(block) ? `${out.get(block)}\n` : ''}${raw.trim()}`);
  }
  return out;
}

/** bunfig.toml's `[install]` table: its keys' values, as written (strings unquoted). */
export function bunInstall(text: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  let table = '';
  for (const raw of (text ?? '').split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    const t = /^\[([^\]]+)\]$/.exec(line);
    if (t) table = t[1].trim();
    else if (table === 'install') {
      const m = /^([\w.-]+)\s*=\s*(.+)$/.exec(line);
      if (m) out.set(m[1], m[2].trim().replace(/^(["'])(.*)\1$/, '$2'));
    }
  }
  return out;
}

const isTrue = (v: string | undefined) => v === 'true';
const positive = (v: string | undefined) => v !== undefined && Number(v) > 0;
/** a duration as Yarn and bun write it: a number (their unit), or a number and a unit ("3d", "12h", "2 weeks") */
const positiveDuration = (v: string | undefined) => v !== undefined && /^\s*\d*\.?\d+/.test(v) && Number(/\d*\.?\d+/.exec(v)![0]) > 0;
const zero = (v: string | undefined) => v !== undefined && /^\s*0+(\.0+)?\s*[a-z ]*$/i.test(v);

// ---------- install scripts and release age

/** The project's files, read relative to its folder; undefined when missing. */
export type ReadFile = (file: string) => string | undefined;

interface Setting {
  /** the setting is right, or the package manager has none, or its version isn't known */
  ok: boolean;
  /** where it's set, or where the fix goes */
  file: string;
  /** what makes it so, in words */
  why: string;
  fix: string;
}

const SCRIPTS_RISK =
  "an install script runs as you, with your tokens and SSH keys, the moment a package is installed: it's how the npm worms of 2025 and 2026 spread";
const AGE_RISK =
  'a malicious release of a real package is usually found and removed within hours to days: a minimum age keeps the project from installing one in that window';

function npmSettings(v: string | undefined, read: ReadFile): { scripts?: Setting; age?: Setting } {
  const rc = iniValues(read('.npmrc'));
  const out: { scripts?: Setting; age?: Setting } = {};
  if (isTrue(rc.get('ignore-scripts'))) out.scripts = { ok: true, file: '.npmrc', why: 'ignore-scripts=true', fix: '' };
  else if (v && atLeast(v, '12.0.0'))
    out.scripts = isTrue(rc.get('dangerously-allow-all-scripts'))
      ? {
          ok: false,
          file: '.npmrc',
          why: `npm ${v} with dangerously-allow-all-scripts=true in .npmrc`,
          fix: "Remove dangerously-allow-all-scripts from .npmrc: npm then runs only the install scripts package.json's allowScripts approves. Approve the few packages that need theirs with `npm install-scripts approve`, then `npm rebuild`.",
        }
      : { ok: true, file: 'package.json', why: `npm ${v} runs only the install scripts allowScripts approves`, fix: '' };
  else if (v && atLeast(v, '11.16.0') && isTrue(rc.get('strict-allow-scripts')))
    out.scripts = { ok: true, file: '.npmrc', why: 'strict-allow-scripts=true', fix: '' };
  else if (v)
    out.scripts = {
      ok: false,
      file: '.npmrc',
      why: `npm ${v} runs every dependency's install scripts${atLeast(v, '11.16.0') ? ' (allowScripts only warns until strict-allow-scripts=true)' : ''}`,
      fix: `Move to npm 12, which runs only the install scripts allowScripts in package.json approves (\`npm install-scripts approve\` records them)${atLeast(v, '11.16.0') ? ', or set `strict-allow-scripts=true` in .npmrc with the approvals in allowScripts' : ', or set `ignore-scripts=true` in .npmrc and run `npm rebuild <package>` for the few that need their scripts'}.`,
    };
  if (v && atLeast(v, '11.10.0'))
    out.age =
      positive(rc.get('min-release-age')) || rc.has('before')
        ? { ok: true, file: '.npmrc', why: `min-release-age=${rc.get('min-release-age') ?? ''}`, fix: '' }
        : {
            ok: false,
            file: '.npmrc',
            why: `npm ${v} has min-release-age, off by default, and .npmrc doesn't set it`,
            fix: 'Set `min-release-age=3` (days) in .npmrc; `min-release-age-exclude` lets a package you must take at once (a security fix) through.',
          };
  return out;
}

function pnpmSettings(v: string | undefined, read: ReadFile): { scripts?: Setting; age?: Setting } {
  if (!v) return {};
  const pkg = parseJson(read('package.json'));
  const field = (pkg?.pnpm ?? {}) as Record<string, unknown>;
  const rc = iniValues(read('.npmrc'));
  const ws = yamlTop(read('pnpm-workspace.yaml'));
  // pnpm 11 reads its settings from pnpm-workspace.yaml alone (.npmrc: auth and registries); 10 also from package.json
  // and .npmrc, where they're kebab-case
  const v11 = atLeast(v, '11.0.0');
  const setting = (name: string): [string, string] | undefined => {
    if (ws.has(name)) return [ws.get(name)!, 'pnpm-workspace.yaml'];
    if (v11) return undefined;
    if (name in field) return [JSON.stringify(field[name]), 'package.json'];
    const kebab = name.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
    return rc.has(kebab) ? [rc.get(kebab)!, '.npmrc'] : rc.has(`${kebab}[]`) ? [rc.get(`${kebab}[]`)!, '.npmrc'] : undefined;
  };
  const out: { scripts?: Setting; age?: Setting } = {};
  const approve = 'Approve the few packages that need their build scripts with `pnpm approve-builds`';
  if (atLeast(v, '10.0.0')) {
    const all = setting('dangerouslyAllowAllBuilds');
    const never = !v11 && !setting('onlyBuiltDependencies') ? setting('neverBuiltDependencies') : undefined;
    const star = v11 ? /^["']?\*["']?\s*:\s*true\b/m.test(ws.get('allowBuilds') ?? '') : false;
    out.scripts = isTrue(all?.[0])
      ? {
          ok: false,
          file: all![1],
          why: `pnpm ${v} with dangerouslyAllowAllBuilds in ${all![1]}`,
          fix: `Remove dangerouslyAllowAllBuilds from ${all![1]}: pnpm then runs only the builds it's told to. ${approve}.`,
        }
      : star
        ? {
            ok: false,
            file: 'pnpm-workspace.yaml',
            why: `pnpm ${v} with allowBuilds approving every package ('*': true)`,
            fix: `Replace the '*' entry of allowBuilds in pnpm-workspace.yaml with the packages that need their build scripts. ${approve}.`,
          }
        : never
          ? {
              ok: false,
              file: never[1],
              why: `pnpm ${v} with neverBuiltDependencies in ${never[1]}, which allows every other package's build`,
              fix: `Replace neverBuiltDependencies with onlyBuiltDependencies (allowBuilds from pnpm 11) in ${never[1]}, listing the packages that need their build scripts. ${approve}.`,
            }
          : { ok: true, file: 'pnpm-workspace.yaml', why: `pnpm ${v} runs only the builds it's told to`, fix: '' };
  } else {
    const only = setting('onlyBuiltDependencies');
    out.scripts =
      isTrue(rc.get('ignore-scripts')) || only
        ? { ok: true, file: only?.[1] ?? '.npmrc', why: only ? 'onlyBuiltDependencies' : 'ignore-scripts=true', fix: '' }
        : {
            ok: false,
            file: 'package.json',
            why: `pnpm ${v} runs every dependency's build scripts`,
            fix: 'Move to pnpm 10 or later, which runs only the builds it is told to (`pnpm approve-builds`), or list the packages that need their build scripts in `pnpm.onlyBuiltDependencies` in package.json.',
          };
  }
  if (atLeast(v, '10.16.0')) {
    const age = setting('minimumReleaseAge');
    const off = v11 ? !!age && zero(age[0]) : !positive(age?.[0]);
    out.age = !off
      ? {
          ok: true,
          file: age?.[1] ?? 'pnpm-workspace.yaml',
          why: age ? `minimumReleaseAge: ${age[0]}` : `pnpm ${v}'s default of a day`,
          fix: '',
        }
      : {
          ok: false,
          file: age?.[1] ?? 'pnpm-workspace.yaml',
          why: age ? `minimumReleaseAge: ${age[0]} in ${age[1]}` : `pnpm ${v} has minimumReleaseAge, off by default before pnpm 11`,
          fix: `Set \`minimumReleaseAge: 4320\` (minutes: 3 days; ${v11 ? "or remove the 0 for pnpm's default of a day" : 'pnpm 11 defaults to a day'}) in pnpm-workspace.yaml; \`minimumReleaseAgeExclude\` lets a package you must take at once (a security fix) through.`,
        };
  }
  return out;
}

function yarnSettings(v: string | undefined, read: ReadFile): { scripts?: Setting; age?: Setting } {
  if (!v) return {};
  const out: { scripts?: Setting; age?: Setting } = {};
  if (!atLeast(v, '2.0.0')) {
    const ignored = isTrue(iniValues(read('.yarnrc')).get('ignore-scripts')) || isTrue(iniValues(read('.npmrc')).get('ignore-scripts'));
    out.scripts = ignored
      ? { ok: true, file: '.yarnrc', why: 'ignore-scripts', fix: '' }
      : {
          ok: false,
          file: '.yarnrc',
          why: `yarn ${v} runs every dependency's install scripts`,
          fix: "Move to Yarn 4.14 or later, which runs no dependency's install scripts unless package.json allows it (`dependenciesMeta: { <package>: { built: true } }`); on yarn 1, `ignore-scripts true` in .yarnrc stops them all.",
        };
    return out; // yarn 1 has no minimum release age
  }
  const rc = yamlTop(read('.yarnrc.yml'));
  const scripts = rc.get('enableScripts');
  const blocked = scripts === undefined ? atLeast(v, '4.14.0') : scripts === 'false';
  out.scripts = blocked
    ? { ok: true, file: '.yarnrc.yml', why: scripts === undefined ? `yarn ${v}'s default` : 'enableScripts: false', fix: '' }
    : {
        ok: false,
        file: '.yarnrc.yml',
        why:
          scripts === undefined
            ? `yarn ${v} runs every dependency's install scripts (enableScripts defaults to true before 4.14)`
            : `enableScripts: ${scripts} in .yarnrc.yml`,
        fix: 'Set `enableScripts: false` in .yarnrc.yml (the default from Yarn 4.14) and allow the few packages that need their scripts in package.json: `dependenciesMeta: { <package>: { built: true } }`.',
      };
  if (atLeast(v, '4.10.0')) {
    const gate = rc.get('npmMinimalAgeGate');
    const off = atLeast(v, '4.15.0') ? zero(gate) : !positiveDuration(gate);
    out.age = !off
      ? { ok: true, file: '.yarnrc.yml', why: gate ? `npmMinimalAgeGate: ${gate}` : `yarn ${v}'s default of a day`, fix: '' }
      : {
          ok: false,
          file: '.yarnrc.yml',
          why: gate ? `npmMinimalAgeGate: ${gate} in .yarnrc.yml` : `yarn ${v} has npmMinimalAgeGate, off by default before 4.15`,
          fix: 'Set `npmMinimalAgeGate: 3d` in .yarnrc.yml (Yarn 4.15 defaults to a day); `npmPreapprovedPackages` lets a package you must take at once (a security fix) through.',
        };
  }
  return out;
}

function bunSettings(v: string | undefined, read: ReadFile): { scripts?: Setting; age?: Setting } {
  // bun runs only the scripts of trustedDependencies, or of its default list: an allowlist in every version
  if (!v || !atLeast(v, '1.3.0')) return {};
  const age = bunInstall(read('bunfig.toml')).get('minimumReleaseAge');
  return {
    age: positiveDuration(age)
      ? { ok: true, file: 'bunfig.toml', why: `minimumReleaseAge = ${age}`, fix: '' }
      : {
          ok: false,
          file: 'bunfig.toml',
          why: age ? `minimumReleaseAge = ${age} in bunfig.toml` : `bun ${v} has minimumReleaseAge, off by default`,
          fix: 'Set `minimumReleaseAge = 259200` (seconds: 3 days) under `[install]` in bunfig.toml; `minimumReleaseAgeExcludes` lets a package you must take at once (a security fix) through.',
        },
  };
}

const SETTINGS: Record<Pm, (v: string | undefined, read: ReadFile) => { scripts?: Setting; age?: Setting }> = {
  npm: npmSettings,
  pnpm: pnpmSettings,
  yarn: yarnSettings,
  bun: bunSettings,
};

// ---------- the lockfile

export type Source = 'registry' | 'git' | 'tarball' | 'local';

export interface LockEntry {
  name: string;
  version: string;
  source: Source;
  /** a registry package's host, where the lockfile records it */
  host?: string;
  integrity: boolean;
  /** as the lockfile's production list names it (node-lock.mts), to tell a dev-only entry */
  label: string;
  /** what to search the lockfile for, for the line of the first entry of a finding */
  marker: string;
}

const GIT = /^(git\+|git:|github:|gitlab:|bitbucket:|ssh:)|^https?:\/\/codeload\.github\.com\/|\.git(#|$)/i;
/** a registry's tarball URL: …/<name>/-/<file>.tgz (npm, Yarn, Verdaccio, Artifactory, Nexus) */
const REGISTRY_TARBALL = /\/-\/[^/]+\.tgz(#.*)?$/i;
const hostOf = (url: string) => {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return undefined;
  }
};
const sourceOfUrl = (url: string): Source =>
  GIT.test(url) ? 'git' : /^(file|link|portal|workspace):/.test(url) ? 'local' : REGISTRY_TARBALL.test(url) ? 'registry' : 'tarball';

function npmEntries(lock: PackageLock): LockEntry[] {
  const out: LockEntry[] = [];
  for (const [path, entry] of Object.entries(lock.packages ?? {})) {
    const e = entry as { version?: string; resolved?: string; integrity?: string; link?: boolean; name?: string; inBundle?: boolean };
    if (!path.includes('node_modules/') || e.link || e.inBundle) continue;
    const name = e.name ?? path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
    const resolved = e.resolved ?? '';
    const source = resolved ? sourceOfUrl(resolved) : 'registry';
    const version = e.version ?? '';
    out.push({
      name,
      version,
      source,
      host: source === 'registry' && resolved ? hostOf(resolved) : undefined,
      integrity: !!e.integrity,
      label: `${name}@${version}`,
      marker: `"${path}"`,
    });
  }
  return out;
}

function pnpmEntries(lock: string): LockEntry[] {
  const out: LockEntry[] = [];
  let section = '';
  let key = '';
  let version = '';
  const flush = (resolution: string) => {
    const [name, ref] = pnpmId(key);
    const field = (f: string) => new RegExp(`\\b${f}:\\s*([^,}\\s]+)`).exec(resolution)?.[1];
    const tarball = field('tarball');
    const source: Source = /gitHosted:\s*true|type:\s*git/.test(resolution)
      ? 'git'
      : field('directory') || /^(file|link):/.test(ref)
        ? 'local'
        : tarball && /^https?:/.test(ref)
          ? 'tarball'
          : 'registry';
    out.push({
      name,
      version: version || ref,
      source,
      host: source === 'registry' && tarball ? hostOf(tarball) : undefined,
      integrity: !!field('integrity'),
      label: `${name}@${ref}`,
      marker: key,
    });
  };
  for (const raw of lock.split(/\r?\n/)) {
    if (!raw.trim()) continue;
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    if (indent === 0) {
      section = before(line, ':');
      continue;
    }
    if (section !== 'packages') continue;
    if (indent === 2) {
      key = line
        .replace(/:\s*(\{\})?\s*$/, '')
        .replace(/^(["'])(.*)\1$/, '$2')
        .replace(/^\//, '');
      version = '';
    } else if (indent === 4 && line.startsWith('version:')) {
      version = line
        .slice('version:'.length)
        .trim()
        .replace(/^(["'])(.*)\1$/, '$2');
      // the version line follows the resolution in pnpm's own order: complete the entry already pushed
      const last = out.at(-1);
      if (last && last.marker === key) last.version = version;
    } else if (indent === 4 && line.startsWith('resolution:')) flush(line.slice('resolution:'.length));
  }
  return out;
}

function yarnEntries(lock: string): LockEntry[] {
  const out: LockEntry[] = [];
  const berry = /^__metadata:/m.test(lock);
  let cur:
    { descriptors: string[]; version: string; resolved: string; integrity: boolean; conditional: boolean; marker: string } | undefined;
  const push = () => {
    if (!cur || !cur.descriptors.length) return;
    const first = cur.descriptors[0];
    const at = first.indexOf('@', 1);
    const name = at > 0 ? first.slice(0, at) : first;
    const ranges = cur.descriptors.map((d) => d.slice(d.indexOf('@', 1) + 1));
    let source: Source;
    if (berry) {
      const ref = cur.resolved.slice(cur.resolved.indexOf('@', 1) + 1);
      source = /^(workspace|portal|link|file|exec):/.test(ref)
        ? 'local'
        : /^npm:/.test(ref) || /^patch:/.test(ref)
          ? 'registry'
          : GIT.test(ref) || ranges.some((r) => GIT.test(r))
            ? 'git'
            : /^https?:/.test(ref)
              ? 'tarball'
              : 'registry';
    } else
      source = ranges.some((r) => GIT.test(r) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(r))
        ? 'git'
        : ranges.some((r) => /^https?:/.test(r))
          ? 'tarball'
          : ranges.some((r) => /^(file|link):/.test(r))
            ? 'local'
            : cur.resolved
              ? sourceOfUrl(cur.resolved)
              : 'registry';
    if (!(berry && cur.version.includes('use.local')))
      out.push({
        name,
        version: cur.version,
        source,
        host: !berry && source === 'registry' && cur.resolved ? hostOf(cur.resolved) : undefined,
        // a package for other platforms (`conditions: os=… & cpu=…`) is never downloaded here, so Yarn records no checksum
        integrity: cur.integrity || cur.conditional,
        label: `${name}@${cur.version}`,
        marker: cur.marker,
      });
  };
  for (const raw of lock.split(/\r?\n/)) {
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    if (indent === 0) {
      push();
      const descriptors = line
        .replace(/:\s*$/, '')
        .split(/,\s*/)
        .map((d) => d.replace(/^["']|["']$/g, '').trim())
        .filter((d) => d && d !== '__metadata');
      cur = { descriptors, version: '', resolved: '', integrity: false, conditional: false, marker: line.replace(/:\s*$/, '') };
    } else if (cur && indent === 2) {
      const m = /^(version|resolved|resolution|integrity|checksum|conditions):?\s+(.+)$/.exec(line);
      if (!m) continue;
      if (m[1] === 'conditions') {
        cur.conditional = true;
        continue;
      }
      const value = m[2].trim().replace(/^(["'])(.*)\1$/, '$2');
      if (m[1] === 'version') cur.version = value;
      else if (m[1] === 'resolved' || m[1] === 'resolution') cur.resolved = value;
      else cur.integrity = true;
    }
  }
  push();
  return out;
}

function bunEntries(text: string): LockEntry[] {
  const lock = parseBunLock(text);
  const out: LockEntry[] = [];
  for (const [key, entry] of Object.entries(lock.packages ?? {})) {
    const id = entry[0];
    const at = id.indexOf('@', 1);
    const name = at > 0 ? id.slice(0, at) : id;
    const ref = at > 0 ? id.slice(at + 1) : '';
    if (/^workspace:/.test(ref)) continue;
    const source: Source =
      GIT.test(ref) || /^[\w.-]+\/[\w.-]+#/.test(ref)
        ? 'git'
        : /^https?:/.test(ref)
          ? 'tarball'
          : /^(file|link):/.test(ref)
            ? 'local'
            : 'registry';
    // a registry package: [id, its registry ("" for the default), its metadata, its integrity]
    const registry = source === 'registry' && typeof entry[1] === 'string' ? entry[1] : '';
    out.push({
      name,
      version: ref,
      source,
      host: registry ? hostOf(registry) : undefined,
      integrity: entry.some((x, i) => i > 0 && typeof x === 'string' && /^sha\d+-/.test(x)),
      label: id,
      marker: `"${key}": [`,
    });
  }
  return out;
}

/** Every package of the lockfile with where it comes from; undefined when it can't be read. */
export function lockEntries(pm: Pm, lockFile: string, text: string): LockEntry[] | undefined {
  try {
    if (pm === 'npm') return npmEntries(JSON.parse(text) as PackageLock);
    if (pm === 'pnpm') return pnpmEntries(text);
    if (pm === 'yarn') return yarnEntries(text);
    return lockFile.endsWith('.lockb') ? undefined : bunEntries(text);
  } catch {
    return undefined;
  }
}

/** The production packages, as node-lock.mts names them: what tells a dev-only entry. */
function production(pm: Pm, text: string, manifests: Manifest[]): Set<string> | undefined {
  try {
    if (pm === 'npm') return npmProduction(JSON.parse(text) as PackageLock);
    if (pm === 'pnpm') return pnpmProduction(text);
    if (pm === 'yarn') return yarnProduction(text, manifests);
    return bunProduction(text);
  } catch {
    return undefined;
  }
}

/** The registries a project configures, besides the public ones: .npmrc, .yarnrc, .yarnrc.yml, bunfig.toml. */
export function configuredRegistries(read: ReadFile): Set<string> {
  const hosts = new Set(['registry.npmjs.org', 'registry.yarnpkg.com', 'registry.npmjs.com']);
  const add = (url: string | undefined) => {
    const h = url && hostOf(url.replace(/^\/\//, 'https://'));
    if (h) hosts.add(h);
  };
  for (const [k, v] of iniValues(read('.npmrc'))) if (k === 'registry' || /^@[^:]+:registry$/.test(k)) add(v);
  add(iniValues(read('.yarnrc')).get('registry'));
  const yml = read('.yarnrc.yml') ?? '';
  for (const m of yml.matchAll(/npmRegistryServer:\s*["']?([^"'\s]+)/g)) add(m[1]);
  const bunfig = read('bunfig.toml') ?? '';
  for (const m of bunfig.matchAll(/(?:registry|url)\s*=\s*["']([^"']+)["']/g)) add(m[1]);
  return hosts;
}

// ---------- the problems

const LIST = 8;
const listed = (labels: string[]) =>
  `${labels.slice(0, LIST).join(', ')}${labels.length > LIST ? ` and ${labels.length - LIST} more` : ''}`;
const lower = (s: 'medium' | 'low'): 'low' | 'note' => (s === 'medium' ? 'low' : 'note');
const lineOf = (text: string, marker: string) => {
  const i = text.indexOf(marker);
  return i < 0 ? undefined : text.slice(0, i).split('\n').length;
};

function parseJson(text: string | undefined): Record<string, unknown> | undefined {
  try {
    const v = JSON.parse(text ?? '') as unknown;
    return typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

export interface PostureInput {
  pm: Pm;
  /** the lockfile's name in the project folder */
  lockFile: string;
  read: ReadFile;
  /** the version that ran the audit ("10.12.1"), when it ran */
  ranVersion?: string;
  /** the workspaces' package.json files (yarn.lock doesn't tell their dev dependencies apart) */
  manifests?: Manifest[];
}

export interface Posture {
  problems: PostureProblem[];
  /** the package manager's version the settings were judged for, and where it comes from */
  version?: string;
  versionFrom?: 'declared' | 'ran';
}

/** The problems of a node project's install posture. */
export function nodePosture({ pm, lockFile, read, ranVersion, manifests }: PostureInput): Posture {
  const pkg = parseJson(read('package.json'));
  const declared = declaredVersion(pkg, pm);
  const version = declared ?? (ranVersion && /^\d+\.\d+\.\d+/.test(ranVersion) ? /^\d+\.\d+\.\d+/.exec(ranVersion)![0] : undefined);
  const problems: PostureProblem[] = [];
  const name = pm === 'npm' ? 'npm' : pm === 'pnpm' ? 'pnpm' : pm === 'yarn' ? 'Yarn' : 'bun';

  const { scripts, age } = SETTINGS[pm](version, read);
  if (scripts && !scripts.ok) {
    const lock = pm === 'npm' ? (parseJson(read(lockFile)) as PackageLock | undefined) : undefined;
    const withScripts = Object.entries(lock?.packages ?? {})
      .filter(([path, e]) => path.includes('node_modules/') && (e as { hasInstallScript?: boolean }).hasInstallScript)
      .map(([path, e]) => {
        const entry = e as { version?: string; dev?: boolean };
        return `${path.slice(path.lastIndexOf('node_modules/') + 13)}@${entry.version ?? ''}${entry.dev ? ' (dev)' : ''}`;
      });
    problems.push({
      rule: 'install-scripts',
      severity: 'medium',
      title: `${name} runs every dependency's install scripts`,
      fix: scripts.fix,
      file: read(scripts.file) !== undefined ? scripts.file : 'package.json',
      details: [
        scripts.why,
        SCRIPTS_RISK,
        withScripts.length ? `${withScripts.length} package(s) in ${lockFile} have install scripts: ${listed(withScripts)}` : '',
      ]
        .filter(Boolean)
        .join(' · '),
    });
  }
  if (age && !age.ok)
    problems.push({
      rule: 'release-age',
      severity: 'low',
      title: `No minimum release age: ${name} installs a release minutes after it's published`,
      fix: age.fix,
      file: read(age.file) !== undefined ? age.file : 'package.json',
      details: `${age.why} · ${AGE_RISK}`,
    });

  const text = read(lockFile);
  const entries = text === undefined ? undefined : lockEntries(pm, lockFile, text);
  if (!text || !entries) return { problems, version, versionFrom: declared ? 'declared' : version ? 'ran' : undefined };
  const prod = production(pm, text, manifests ?? (pkg ? [pkg as Manifest] : []));
  /** the entries a finding is about: listed production first, the severity one step lower when none is production */
  const add = (
    rule: PostureRule,
    list: LockEntry[],
    severity: 'medium' | 'low',
    title: (n: number) => string,
    fix: string,
    key?: string,
  ) => {
    if (!list.length) return;
    const isProd = (e: LockEntry) => !prod || prod.has(e.label);
    const sorted = [...list].sort((a, b) => Number(isProd(b)) - Number(isProd(a)) || a.label.localeCompare(b.label));
    const anyProd = sorted.some(isProd);
    problems.push({
      rule,
      severity: anyProd ? severity : lower(severity),
      title: title(list.length),
      fix,
      file: lockFile,
      line: lineOf(text, sorted[0].marker),
      details: `${listed(sorted.map((e) => `${e.name}@${e.version}${isProd(e) ? '' : ' (dev)'}`))}${anyProd ? '' : ' · only dev dependencies'}`,
      key,
    });
  };
  add(
    'git',
    entries.filter((e) => e.source === 'git'),
    'medium',
    (n) => `${n} dependenc${n === 1 ? 'y' : 'ies'} installed from git`,
    "Depend on a registry release instead (the package's own, or one published to your registry). A git dependency is whatever its repository holds, runs its `prepare` script when installed, and no audit can name it; if it must stay, pin a full commit SHA.",
  );
  add(
    'tarball',
    entries.filter((e) => e.source === 'tarball'),
    'medium',
    (n) => `${n} dependenc${n === 1 ? 'y' : 'ies'} installed from a tarball URL`,
    'Depend on a registry release instead (or publish the package to your registry): a URL serves whatever its host puts there, and no audit can name it.',
  );
  add(
    'integrity',
    entries.filter((e) => e.source === 'registry' && !e.integrity),
    'medium',
    (n) => `${n} registry package${n === 1 ? '' : 's'} without an integrity hash in ${lockFile}`,
    `Have ${name} write the missing hashes: remove those entries from ${lockFile} and install again (with a current version, which records one for every registry package). Without a hash, a tampered tarball installs unnoticed.`,
  );
  const registries = configuredRegistries(read);
  const byHost = new Map<string, LockEntry[]>();
  for (const e of entries)
    if (e.source === 'registry' && e.host && !registries.has(e.host)) byHost.set(e.host, [...(byHost.get(e.host) ?? []), e]);
  for (const [host, list] of [...byHost].sort(([a], [b]) => a.localeCompare(b)))
    add(
      'registry-host',
      list,
      'low',
      (n) => `${n} package${n === 1 ? '' : 's'} from ${host}, a registry the project doesn't configure`,
      `If ${host} is your registry, configure it in the project (\`registry=\` or \`@scope:registry=\` in .npmrc, \`npmRegistryServer\` in .yarnrc.yml), so every clone and CI install from it; if it isn't, find out why these packages come from it.`,
      host,
    );
  return { problems, version, versionFrom: declared ? 'declared' : version ? 'ran' : undefined };
}
