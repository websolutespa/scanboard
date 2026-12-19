/**
 * Runtimes, frameworks and base images past their end of life, against endoflife.date's catalogue
 * (https://endoflife.date): a project on Node 18, PHP 7.4, Laravel 8 or .NET 6 gets no security fixes any more,
 * whatever its dependencies' advisories say.
 *
 * What is read, per project (a "pin": what sets a version, where):
 *
 * - runtimes: `.nvmrc`, `.node-version`, `engines.node`; `.python-version`, `requires-python`, the Pipfile's
 *   `python_version`, Poetry's `python`; `TargetFramework(s)`; composer.json's `require.php` and `config.platform.php`.
 * - frameworks: the project's direct dependencies the catalogue knows (endoflife.date's own package identifiers, plus
 *   PACKAGE_PRODUCTS for the metapackages it lacks: drupal/core-recommended, symfony/framework-bundle…), at the
 *   version the lockfile has. A node project's workspace packages are read too (`workspaces` in package.json,
 *   `packages` in pnpm-workspace.yaml): Next.js is often in `apps/web/package.json`, not in the root's.
 * - base images: every Dockerfile's `FROM` (node:18-alpine, php:7.4-fpm, mcr.microsoft.com/dotnet/aspnet:6.0), and
 *   the Alpine, Debian or Ubuntu release a tag names (node:18-bullseye).
 * - Compose services' images: every Compose file's `image:` (postgres:12, redis:6.2-alpine), but not a service's that
 *   it builds (its `image:` names what the build tags: its Dockerfile is read instead).
 * - Kubernetes workloads' images: every `image:` of a manifest (a YAML document with `apiVersion` and `kind`), and a
 *   Helm chart's values (`image.repository` and `image.tag`, or `image: redis:7`) beside its Chart.yaml. Not one
 *   templated (`{{ … }}`, `${…}`): its tag is unknown.
 * - WordPress core: a wordpress project's wp-includes/version.php (WordPress installed by hand or by its updater).
 *
 * A version that runs (.nvmrc, a lockfile, a FROM tag) is checked as it is. WordPress's is also checked against its
 * line's latest release (BEHIND_PRODUCTS): WordPress gives every line from 4.7 its security fixes, but only as that
 * line's next release, so a site on 6.8.2 when 6.8.13 is out lacks them, though 6.8 has no end of life. A range a manifest allows (`^7.4`,
 * `16.x`, `>=3.8`) is a finding only when every release it allows is past its end of life: `>=18` allows supported
 * ones, so it isn't.
 *
 * The catalogue is downloaded whole (nothing about the project leaves the machine) and cached for 7 days; offline, an
 * older copy is used and said so. Everything but loadCatalogue is pure, tested in test/eol.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { lockedPackages, type ComposerJson, type ComposerLock } from './composer.mjs';
import { projectDir, type ProjectSpec } from './config.mjs';
import { isTestProject } from './dotnet.mjs';
import { isDevRequirements, normalizeName, parsePinned, parsePipfileLock } from './python.mjs';
import { before, cutComment } from './text.mjs';
import { wordpressSite } from './wordpress.mjs';

// ---------- the catalogue

export interface EolRelease {
  /** the release line: "18", "3.12", "8", "11.4", "3.5-sp1" */
  name: string;
  codename?: string;
  isLts: boolean;
  releaseDate?: string;
  /** ISO date its support ends (security fixes included); none when not announced */
  eolFrom?: string;
  /** past its end of life when the catalogue was made (for releases with no date) */
  isEol: boolean;
  /** its latest version: "18.20.8" */
  latest?: string;
}
export interface EolProduct {
  /** endoflife.date's name: nodejs, laravel, dotnet */
  name: string;
  /** for people: Node.js, Laravel, Microsoft .NET */
  label: string;
  /** package identifiers: pkg:npm/next, pkg:composer/laravel/framework, pkg:docker/library/node */
  purls: string[];
  /** newest first */
  releases: EolRelease[];
}
export interface EolCatalogue {
  fetchedAt: number;
  products: EolProduct[];
}

interface RawProduct {
  name?: string;
  label?: string;
  identifiers?: { type?: string; id?: string }[];
  releases?: {
    name?: string;
    codename?: string | null;
    isLts?: boolean;
    releaseDate?: string | null;
    isEol?: boolean;
    eolFrom?: string | null;
    latest?: { name?: string } | null;
  }[];
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The parts of endoflife.date's /api/v1/products/full answer scanboard uses, or why it isn't one. */
export function trimCatalogue(raw: unknown, fetchedAt: number): EolCatalogue | string {
  if (!isObject(raw) || !Array.isArray(raw.result)) return 'not endoflife.date\'s product list (no "result")';
  const products = (raw.result as RawProduct[])
    .filter((p) => typeof p.name === 'string' && Array.isArray(p.releases))
    .map((p): EolProduct => ({
      name: p.name!,
      label: p.label || p.name!,
      purls: (p.identifiers ?? []).filter((i) => i.type === 'purl' && typeof i.id === 'string').map((i) => decodeURIComponent(i.id!)),
      releases: p
        .releases!.filter((r) => typeof r.name === 'string')
        .map((r) => ({
          name: r.name!,
          codename: r.codename || undefined,
          isLts: !!r.isLts,
          releaseDate: r.releaseDate || undefined,
          eolFrom: typeof r.eolFrom === 'string' ? r.eolFrom : undefined,
          isEol: !!r.isEol,
          latest: r.latest?.name || undefined,
        })),
    }));
  if (!products.length) return 'endoflife.date answered with no products';
  return { fetchedAt, products };
}

export const CATALOGUE_URL = 'https://endoflife.date/api/v1/products/full';
const MAX_AGE = 7 * 86_400_000;

/**
 * The catalogue: the cached copy when under 7 days old, else downloaded (about 3 MB, trimmed to what's used before
 * it's cached). Unreachable: an older copy, with a note saying how old; none at all: why, as a string.
 */
export async function loadCatalogue(
  cacheFile: string,
  fetchImpl: typeof fetch = fetch,
  now = Date.now(),
): Promise<{ catalogue: EolCatalogue; note?: string } | string> {
  let cached: EolCatalogue | undefined;
  try {
    cached = JSON.parse(readFileSync(cacheFile, 'utf8')) as EolCatalogue;
    if (!Array.isArray(cached.products) || typeof cached.fetchedAt !== 'number') cached = undefined;
  } catch {
    // none yet
  }
  if (cached && now - cached.fetchedAt < MAX_AGE) return { catalogue: cached };
  let problem: string;
  try {
    const res = await fetchImpl(CATALOGUE_URL, { signal: AbortSignal.timeout(60_000) });
    if (!res.ok) problem = `endoflife.date answered ${res.status}`;
    else {
      const trimmed = trimCatalogue(await res.json(), now);
      if (typeof trimmed !== 'string') {
        writeFileSync(cacheFile, JSON.stringify(trimmed));
        return { catalogue: trimmed };
      }
      problem = trimmed;
    }
  } catch (e) {
    problem = `endoflife.date unreachable (${(e as Error).message})`;
  }
  if (cached) return { catalogue: cached, note: `${problem}: using the copy of ${new Date(cached.fetchedAt).toISOString().slice(0, 10)}` };
  return problem;
}

// ---------- versions and ranges

/** The leading numbers of a version: "v18.17.0" → [18, 17, 0], "3.5-sp1" → [3, 5]; none for "lts", "dev-main". */
export function versionParts(v: string): number[] | undefined {
  const m = /^v?(\d+(?:\.\d+)*)/i.exec(v.trim());
  return m ? m[1].split('.').map(Number) : undefined;
}

/** Compared part by part, missing parts as 0. */
function compareParts(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

const codenameMatches = (r: EolRelease, name: string) => {
  const c = r.codename?.toLowerCase();
  const n = name.toLowerCase();
  return !!c && (c === n || c.split(/\s+/)[0] === n);
};

/**
 * The release line a version belongs to: the longest release name its numbers start with ("18.17.0" → 18, "3.12.4" →
 * 3.12, "8.0" → .NET's 8), or the release with that codename ("bullseye", "jammy").
 */
export function releaseFor(product: EolProduct, version: string): EolRelease | undefined {
  const v = versionParts(version);
  if (!v) return product.releases.find((r) => codenameMatches(r, version));
  let best: { r: EolRelease; n: number } | undefined;
  for (const r of product.releases) {
    const p = versionParts(r.name);
    if (!p || p.length > v.length || p.some((x, i) => x !== v[i])) continue;
    if (!best || p.length > best.n) best = { r, n: p.length };
  }
  return best?.r;
}

/** How package managers read `~`, a bare partial version and `|`. */
export type Dialect = 'npm' | 'composer' | 'pep440';
type Op = '>=' | '>' | '<' | '<=' | '=' | '!=';
type Comparator = { op: Op; v: number[] };

const bump = (v: number[], i: number) => [...v.slice(0, i), v[i] + 1];

/** One comparator as written ("^7.4", "~=3.8", "16.x", ">=18") as plain ones; undefined when not understood. */
function expand(token: string, dialect: Dialect): Comparator[] | undefined {
  const m = /^(>=|<=|>|<|===|==|=|!=|~=|\^|~)?v?(.*)$/i.exec(token);
  if (!m) return undefined;
  const op = m[1] ?? '';
  const raw = m[2].trim();
  if (raw === '' || /^[x*]$/i.test(raw)) return [];
  const segs = raw.split('.');
  const wild = segs.findIndex((s) => /^[x*]$/i.test(s));
  const nums = (wild >= 0 ? segs.slice(0, wild) : segs).map((s) => Number.parseInt(s, 10));
  if (!nums.length || nums.some((n) => Number.isNaN(n))) return undefined;
  // npm and Composer read "16" or "8.1" as every version in it; PEP 440's "==3.8" is 3.8.0 only
  const range = wild >= 0 || (dialect !== 'pep440' && segs.length < 3);
  const last = nums.length - 1;
  switch (op) {
    case '':
    case '=':
    case '==':
    case '===':
      return range
        ? [
            { op: '>=', v: nums },
            { op: '<', v: bump(nums, last) },
          ]
        : [{ op: '=', v: nums }];
    case '!=':
      return wild >= 0 ? [] : [{ op: '!=', v: nums }];
    case '^': {
      const i = nums.findIndex((n) => n !== 0);
      return [
        { op: '>=', v: nums },
        { op: '<', v: bump(nums, i < 0 ? last : i) },
      ];
    }
    case '~': {
      // npm: ~1.2 and ~1.2.3 stay in 1.2; Composer: ~1.2 is <2.0, ~1.2.3 is <1.3
      const i = dialect === 'npm' ? (nums.length >= 2 ? 1 : 0) : nums.length >= 3 ? 1 : 0;
      return [
        { op: '>=', v: nums },
        { op: '<', v: bump(nums, i) },
      ];
    }
    case '~=':
      return nums.length < 2
        ? undefined
        : [
            { op: '>=', v: nums },
            { op: '<', v: bump(nums, nums.length - 2) },
          ];
    case '<=':
      return range ? [{ op: '<', v: bump(nums, last) }] : [{ op: '<=', v: nums }];
    case '>':
      return range ? [{ op: '>=', v: bump(nums, last) }] : [{ op: '>', v: nums }];
    default:
      return [{ op: op as Op, v: nums }];
  }
}

/** A range as alternatives of comparators, all of which must hold; undefined when not understood. */
export function parseRange(text: string, dialect: Dialect): Comparator[][] | undefined {
  const alternatives = dialect === 'pep440' ? [text] : text.split(dialect === 'npm' ? '||' : /\|\|?/);
  const out: Comparator[][] = [];
  for (const alt of alternatives) {
    const hyphen = /^\s*(\S+)\s+-\s+(\S+)\s*$/.exec(alt);
    const tokens = hyphen
      ? [`>=${hyphen[1]}`, `<=${hyphen[2]}`]
      : alt
          .replace(/(>=|<=|>|<|===|==|=|!=|~=|\^|~)\s+/g, '$1')
          .split(/[\s,]+/)
          .filter(Boolean);
    const comparators: Comparator[] = [];
    for (const t of tokens) {
      const c = expand(t, dialect);
      if (!c) return undefined;
      comparators.push(...c);
    }
    out.push(comparators);
  }
  return out;
}

export function satisfies(version: number[], range: Comparator[][]): boolean {
  return range.some((alt) =>
    alt.every(({ op, v }) => {
      const d = compareParts(version, v);
      return op === '>=' ? d >= 0 : op === '>' ? d > 0 : op === '<' ? d < 0 : op === '<=' ? d <= 0 : op === '=' ? d === 0 : d !== 0;
    }),
  );
}

// ---------- status

export type EolStatus = 'ended' | 'ending' | 'supported';
/** a release ending within this many days is reported, at low severity */
export const SOON_DAYS = 90;

const addDays = (day: string, n: number) => new Date(Date.parse(`${day}T00:00:00Z`) + n * 86_400_000).toISOString().slice(0, 10);

/** Past its end of life, ending within SOON_DAYS, or supported, on `today` (ISO date). */
export function statusOf(r: EolRelease, today: string): EolStatus {
  if (r.eolFrom) return r.eolFrom <= today ? 'ended' : r.eolFrom <= addDays(today, SOON_DAYS) ? 'ending' : 'supported';
  return r.isEol ? 'ended' : 'supported';
}

/**
 * Where to go from `current`: the releases after it that stay supported past SOON_DAYS (only the LTS ones when the
 * product has any); `step` the oldest of them (the smallest move), `latest` the newest.
 */
export function targetsFor(
  product: EolProduct,
  current: EolRelease | undefined,
  today: string,
): { step?: EolRelease; latest?: EolRelease } {
  const cur = current && versionParts(current.name);
  const ok = product.releases.filter((r) => {
    if (statusOf(r, today) !== 'supported') return false;
    const p = versionParts(r.name);
    return !cur || !p || compareParts(p, cur) > 0;
  });
  const lts = ok.filter((r) => r.isLts);
  const pool = lts.length ? lts : ok;
  return { step: pool.at(-1), latest: pool[0] };
}

// ---------- pins: what sets a version, where

export interface Pin {
  /** endoflife.date's product */
  product: string;
  /** the version that runs (or its line, or a codename: "bullseye") */
  version?: string;
  /** or the range a manifest allows */
  range?: { text: string; dialect: Dialect };
  /** repository-relative, forward slashes */
  file: string;
  line?: number;
  /** what sets it, in words: ".nvmrc", "engines.node", "FROM node:18-alpine", "laravel/framework" */
  what: string;
  kind: 'runtime' | 'framework' | 'image';
  /** a dev dependency, a test project, a build stage: less urgent */
  secondary: boolean;
  package?: { name: string; version: string; ecosystem: string; purl?: string };
  /** "node web", "php ." */
  project?: string;
  /** what runs the image, pulled as it is, not built: a Compose service, a Kubernetes workload, a Helm chart's values */
  runs?: { by: 'compose' | 'kubernetes' | 'helm'; name: string };
}

/** Packages the catalogue has no identifier for, though they are the product: metapackages, the core of a CMS. */
export const PACKAGE_PRODUCTS: Record<string, string> = {
  'npm:electron': 'electron',
  'composer:symfony/framework-bundle': 'symfony',
  'composer:symfony/http-kernel': 'symfony',
  'composer:symfony/symfony': 'symfony',
  'composer:drupal/core-recommended': 'drupal',
  'composer:typo3/cms-core': 'typo3',
  'composer:magento/product-community-edition': 'magento',
  'composer:magento/framework': 'magento',
  'composer:shopware/core': 'shopware',
  'composer:shopware/platform': 'shopware',
  'composer:craftcms/cms': 'craft-cms',
  'composer:roots/wordpress': 'wordpress',
  'composer:roots/wordpress-no-content': 'wordpress',
  'composer:johnpbloch/wordpress-core': 'wordpress',
  'nuget:umbraco.cms': 'umbraco',
  'nuget:umbraco.cms.core': 'umbraco',
  'nuget:umbracocms': 'umbraco',
};

/** Images the catalogue has no identifier for. */
export const IMAGE_PRODUCTS: Record<string, string> = {
  php: 'php',
  nginx: 'nginx',
  httpd: 'apache-http-server',
  alpine: 'alpine-linux',
  debian: 'debian',
  ubuntu: 'ubuntu',
  'eclipse-temurin': 'eclipse-temurin',
  'mcr.microsoft.com/dotnet/aspnet': 'dotnet',
  'mcr.microsoft.com/dotnet/runtime': 'dotnet',
  'mcr.microsoft.com/dotnet/runtime-deps': 'dotnet',
  'mcr.microsoft.com/dotnet/sdk': 'dotnet',
  // what Compose files run beside the app, whose tag is the product's version
  mongo: 'mongodb',
  rabbitmq: 'rabbitmq',
  elasticsearch: 'elasticsearch',
  'docker.elastic.co/elasticsearch/elasticsearch': 'elasticsearch',
  kibana: 'kibana',
  'docker.elastic.co/kibana/kibana': 'kibana',
  logstash: 'logstash',
  'docker.elastic.co/logstash/logstash': 'logstash',
  tomcat: 'tomcat',
  haproxy: 'haproxy',
  solr: 'solr',
  influxdb: 'influxdb',
  'quay.io/keycloak/keycloak': 'keycloak',
  'keycloak/keycloak': 'keycloak',
  'grafana/grafana': 'grafana',
  'grafana/grafana-oss': 'grafana',
  'jenkins/jenkins': 'jenkins',
  nextcloud: 'nextcloud',
  redmine: 'redmine',
};

/** Node.js LTS codenames, for `.nvmrc` files saying lts/hydrogen (the catalogue has none for Node). */
const NODE_LTS: Record<string, string> = {
  argon: '4',
  boron: '6',
  carbon: '8',
  dubnium: '10',
  erbium: '12',
  fermium: '14',
  gallium: '16',
  hydrogen: '18',
  iron: '20',
  jod: '22',
  krypton: '24',
};

type Ecosystem = 'npm' | 'composer' | 'pypi' | 'nuget';
const keyOf = (eco: Ecosystem, name: string) =>
  `${eco}:${eco === 'npm' ? name : eco === 'pypi' ? normalizeName(name) : name.toLowerCase()}`;

/** Package (ecosystem:name) → product: the catalogue's identifiers, then PACKAGE_PRODUCTS for products it has. */
export function packageProducts(catalogue: EolCatalogue): Map<string, string> {
  const names = new Set(catalogue.products.map((p) => p.name));
  const map = new Map<string, string>();
  for (const p of catalogue.products)
    for (const purl of p.purls) {
      const m = /^pkg:(npm|composer|pypi|nuget)\/(.+?)(@|\?|$)/.exec(purl);
      if (m && !map.has(keyOf(m[1] as Ecosystem, m[2]))) map.set(keyOf(m[1] as Ecosystem, m[2]), p.name);
    }
  for (const [k, product] of Object.entries(PACKAGE_PRODUCTS)) if (names.has(product) && !map.has(k)) map.set(k, product);
  return map;
}

/** Image repository → product: IMAGE_PRODUCTS, then the catalogue's docker identifiers. */
function imageProduct(catalogue: EolCatalogue, repo: string): string | undefined {
  const r = repo.replace(/^(docker\.io|index\.docker\.io)\//, '').replace(/^library\//, '');
  if (IMAGE_PRODUCTS[r] && catalogue.products.some((p) => p.name === IMAGE_PRODUCTS[r])) return IMAGE_PRODUCTS[r];
  const purl = r.includes('/') ? `pkg:docker/${r}` : `pkg:docker/library/${r}`;
  const found = catalogue.products.find((p) => p.purls.includes(purl))?.name;
  // Bitnami's images, which Helm charts use most, are named after their product: bitnami/postgresql, bitnamilegacy/mongodb
  const bitnami = /^bitnami(?:legacy)?\/([\w.-]+)$/.exec(r);
  if (found || !bitnami) return found;
  return catalogue.products.find((p) => p.name === bitnami[1])?.name ?? imageProduct(catalogue, bitnami[1]);
}

const lineAt = (text: string, index: number) => (index < 0 ? undefined : text.slice(0, index).split('\n').length);
const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
/** The line of a JSON key inside an object ("engines" → "node"), or of its first occurrence. */
function jsonKeyLine(text: string, key: string, inside?: string): number | undefined {
  const k = `"${escapeRegex(key)}"\\s*:`;
  const m = (inside ? new RegExp(`"${escapeRegex(inside)}"\\s*:\\s*\\{[^}]*?${k}`) : new RegExp(k)).exec(text);
  return m ? lineAt(text, m.index + m[0].length) : undefined;
}
function parseJson<T>(text: string | undefined): T | undefined {
  if (text === undefined) return undefined;
  try {
    return JSON.parse(text) as T;
  } catch {
    return undefined;
  }
}

/**
 * pnpm-lock.yaml: the version of each direct dependency of one importer: the project at its root (".", v5's top level
 * without importers) or a workspace package ("packages/ui", relative to the lockfile).
 */
export function pnpmDirectVersions(text: string, importer = '.'): Map<string, string> {
  const out = new Map<string, string>();
  const lines = text.split(/\r?\n/);
  const importers = lines.findIndex((l) => /^importers:\s*$/.test(l));
  if (importers >= 0) {
    const key = new RegExp(`^ {2}(['"]?)${escapeRegex(importer)}\\1:\\s*$`);
    const start = lines.findIndex((l, i) => i > importers && key.test(l));
    if (start < 0) return out;
    let name: string | undefined;
    for (let i = start + 1; i < lines.length; i++) {
      const l = lines[i];
      if (/^\S/.test(l) || /^ {2}\S/.test(l)) break;
      const dep = /^ {6}(['"]?)(.+?)\1:\s*$/.exec(l);
      if (dep) name = dep[2];
      const version = /^ {8}version:\s*['"]?([^'"(\s]+)/.exec(l);
      if (version && name) out.set(name, version[1]);
    }
    return out;
  }
  if (importer !== '.') return out;
  let inDeps = false;
  for (const l of lines) {
    if (/^\S/.test(l)) inDeps = /^(dependencies|devDependencies|optionalDependencies):\s*$/.test(l);
    const dep = inDeps && /^ {2}(['"]?)(.+?)\1:\s*['"]?([^'"_(\s]+)/.exec(l);
    if (dep) out.set(dep[2], dep[3]);
  }
  return out;
}

/** A workspace pattern ("packages/*", "apps/**", "apps/web") as a regular expression on a folder path. */
const workspacePattern = (pattern: string) =>
  new RegExp(
    `^${pattern
      .replace(/^\.\//, '')
      .replace(/\/+$/, '')
      .split('/')
      .map((part) => (part === '**' ? '.*' : part.split('*').map(escapeRegex).join('[^/]*')))
      .join('/')
      .replace(/\.\*\//g, '(?:.*/)?')}$`,
  );

/**
 * The workspace packages of the node project in `dir`: the folders, repository-relative, of the package.json files git
 * sees that `workspaces` in its package.json (a list, or yarn's `{ packages }`) or `packages` in its
 * pnpm-workspace.yaml match; `!` patterns leave folders out. The project's own folder is never one.
 */
export function nodeWorkspaces(dir: string, files: string[], read: (file: string) => string | undefined): string[] {
  const inDir = (name: string) => (dir === '.' ? name : `${dir}/${name}`);
  const patterns: string[] = [];
  const manifest = parseJson<{ workspaces?: unknown }>(read(inDir('package.json')));
  const ws = manifest?.workspaces;
  const listed = Array.isArray(ws) ? ws : isObject(ws) && Array.isArray(ws.packages) ? ws.packages : [];
  patterns.push(...listed.filter((p): p is string => typeof p === 'string'));
  const pnpm = read(inDir('pnpm-workspace.yaml'));
  if (pnpm !== undefined) {
    let inPackages = false;
    for (const l of pnpm.split(/\r?\n/)) {
      if (/^\S/.test(l)) inPackages = /^packages:\s*$/.test(l);
      const item = inPackages && /^\s+-\s*(['"]?)(.+?)\1\s*(#.*)?$/.exec(l);
      if (item) patterns.push(item[2]);
    }
  }
  const include = patterns.filter((p) => !p.startsWith('!')).map(workspacePattern);
  const exclude = patterns.filter((p) => p.startsWith('!')).map((p) => workspacePattern(p.slice(1)));
  const found = new Set<string>();
  for (const f of files) {
    if (!/(^|\/)package\.json$/.test(f)) continue;
    const folder = f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '.';
    const rel = dir === '.' ? folder : folder.startsWith(`${dir}/`) ? folder.slice(dir.length + 1) : undefined;
    if (!rel || rel === '.' || rel.split('/').includes('node_modules')) continue;
    if (include.some((re) => re.test(rel)) && !exclude.some((re) => re.test(rel))) found.add(folder);
  }
  return [...found].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** uv.lock: each package's version (normalized name). */
export function uvLockVersions(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    if (name && version) out.set(normalizeName(name), version);
  }
  return out;
}

/** What a pyproject.toml or Pipfile says, read line by line: direct dependencies, the Python it requires. */
export function pythonManifest(text: string): {
  prod: string[];
  dev: string[];
  python?: { text: string; line: number; dialect: Dialect; exact: boolean; what: string };
} {
  const prod: string[] = [];
  const dev: string[] = [];
  let python: ReturnType<typeof pythonManifest>['python'];
  let table = '';
  let array: string[] | undefined;
  const nameOf = (spec: string) => /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(spec)?.[1];
  const strings = (s: string) => [...s.matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    const line = cutComment(raw).trim();
    if (array) {
      for (const s of strings(line)) if (nameOf(s)) array.push(nameOf(s)!);
      if (line.includes(']')) array = undefined;
      return;
    }
    const header = /^\[([^[\]]+)\]$/.exec(line);
    if (header) {
      table = header[1].trim();
      return;
    }
    const kv = /^("?)([A-Za-z0-9._-]+)\1\s*=(.*)$/.exec(line);
    if (!kv) return;
    const key = kv[2];
    const value = kv[3].trim();
    const openArray = (into: string[]) => {
      for (const s of strings(value)) if (nameOf(s)) into.push(nameOf(s)!);
      if (value.startsWith('[') && !value.includes(']')) array = into;
    };
    const quoted = strings(value)[0];
    if (table === 'project' && key === 'dependencies') openArray(prod);
    else if (table === 'project' && key === 'requires-python' && quoted)
      python = { text: quoted, line: i + 1, dialect: 'pep440', exact: false, what: 'requires-python' };
    else if (table === 'project.optional-dependencies') openArray(prod);
    else if (table === 'dependency-groups' || (table === 'tool.uv' && key === 'dev-dependencies')) openArray(dev);
    else if (table === 'tool.poetry.dependencies' || table === 'packages') {
      if (key === 'python' && quoted) python = { text: quoted, line: i + 1, dialect: 'npm', exact: false, what: 'poetry python' };
      else prod.push(key);
    } else if (
      /^tool\.poetry\.(group\.[^.]+\.)?dev-dependencies$|^tool\.poetry\.group\.[^.]+\.dependencies$/.test(table) ||
      table === 'dev-packages'
    )
      dev.push(key);
    else if (table === 'requires' && (key === 'python_version' || key === 'python_full_version') && quoted)
      python = { text: quoted, line: i + 1, dialect: 'pep440', exact: true, what: `Pipfile ${key}` };
  });
  return { prod, dev, python };
}

/** The first meaningful line of .nvmrc / .node-version / .python-version, as a version (lts/hydrogen → 18). */
function versionFile(text: string, node: boolean): string | undefined {
  const first = text
    .split(/\r?\n/)
    .map((l) => before(l, '#').trim())
    .find(Boolean);
  if (!first) return undefined;
  const lts = /^lts\/(.+)$/i.exec(first);
  if (node && lts) return NODE_LTS[lts[1].toLowerCase()];
  return versionParts(first) ? first.replace(/^v/i, '') : undefined;
}

/** A target framework moniker's runtime: net8.0 → .NET 8.0, netcoreapp3.1 → .NET 3.1, net48 → .NET Framework 4.8. */
export function frameworkRuntime(tfm: string): { product: string; version: string } | undefined {
  const t = tfm.trim().toLowerCase();
  const core = /^net(?:coreapp)?(\d+)\.(\d+)/.exec(t);
  if (core) return { product: 'dotnet', version: `${core[1]}.${core[2]}` };
  const fx = /^net(\d)(\d)(\d)?$/.exec(t);
  if (fx) return { product: 'dotnetfx', version: [fx[1], fx[2], fx[3]].filter(Boolean).join('.') };
  return undefined;
}

/**
 * Every `FROM` of a Dockerfile, in order: the image as written, with the `ARG` defaults declared before it filled in
 * (`${NODE_VERSION:-22}`), its line, and the stage it starts (`AS build`, lower case).
 */
export function dockerFroms(text: string): { image: string; line: number; stage?: string }[] {
  const args = new Map<string, string>();
  const froms: { image: string; line: number; stage?: string }[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    const arg = /^ARG\s+([A-Za-z_]\w*)=("?)([^"\s]*)\2/i.exec(line);
    if (arg && !args.has(arg[1])) args.set(arg[1], arg[3]);
    const from = /^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
    if (from) {
      const image = from[1].replace(/\$\{?([A-Za-z_]\w*)(?::-([^}]*))?\}?/g, (_, n: string, d?: string) => args.get(n) ?? d ?? '');
      froms.push({ image, line: i + 1, stage: from[2]?.toLowerCase() });
    }
  });
  return froms;
}

/** Every `FROM` of a Dockerfile: the image's product and version, and the OS release its tag names. */
export function dockerPins(text: string, file: string, catalogue: EolCatalogue): Pin[] {
  const stages = new Set<string>();
  const froms = dockerFroms(text);
  const pins: Pin[] = [];
  froms.forEach(({ image, line, stage }, index) => {
    const secondary = index < froms.length - 1; // a build stage: not what ships
    const { repo, tag } = splitImage(image);
    if (repo === 'scratch' || stages.has(repo) || !tag) {
      if (stage) stages.add(stage);
      return;
    }
    if (stage) stages.add(stage);
    pins.push(...imagePins(repo, tag, { file, line, what: `FROM ${image}`, kind: 'image', secondary }, catalogue));
  });
  return pins;
}

/** An image reference split: its repository (lower case) and its tag, without a digest; no tag: empty. */
function splitImage(image: string): { repo: string; tag: string } {
  const ref = image.replace(/@sha256:[0-9a-f]+$/i, '');
  const slash = ref.lastIndexOf('/');
  const colon = ref.lastIndexOf(':');
  return { repo: (colon > slash ? ref.slice(0, colon) : ref).toLowerCase(), tag: colon > slash ? ref.slice(colon + 1) : '' };
}

/** An image's pins: its product and version, and the OS release its tag names. */
function imagePins(repo: string, tag: string, base: Omit<Pin, 'product' | 'version'>, catalogue: EolCatalogue): Pin[] {
  const pins: Pin[] = [];
  const [first, ...rest] = tag.split('-');
  const product = imageProduct(catalogue, repo);
  const known = product && catalogue.products.find((p) => p.name === product);
  if (known && (versionParts(first) || known.releases.some((r) => codenameMatches(r, first))))
    pins.push({ ...base, product: known.name, version: first });
  // the OS under it: node:18-alpine3.17, python:3.8-slim-bullseye, php:7.4-fpm-buster
  rest.forEach((part, i) => {
    // Bitnami's: 13.4.0-debian-11-r0
    if (part === 'debian' && /^\d+$/.test(rest[i + 1] ?? '')) pins.push({ ...base, product: 'debian', version: rest[i + 1] });
    const alpine = /^alpine(\d+\.\d+)$/.exec(part);
    if (alpine) pins.push({ ...base, product: 'alpine-linux', version: alpine[1] });
    for (const os of ['debian', 'ubuntu'])
      if (catalogue.products.find((p) => p.name === os)?.releases.some((r) => codenameMatches(r, part)))
        pins.push({ ...base, product: os, version: part });
  });
  return pins;
}

const yamlScalar = (raw: string) => {
  const v = raw.trim();
  const quoted = /^(["'])(.*?)\1\s*(#.*)?$/.exec(v);
  return quoted ? quoted[2] : cutComment(v).trim();
};

/**
 * Every service of a Compose file (the top-level `services:` block, by indentation): its name, line, `image:` (with
 * `${VAR:-default}` filled in by its default; a variable without one leaves the image out, its tag unknown) and
 * whether it has `build:`. Not a YAML parser: an image set through an anchor (`<<: *defaults`) or in flow style isn't
 * read.
 */
export function composeServices(text: string): { name: string; line: number; image?: string; imageLine?: number; built: boolean }[] {
  const services: { name: string; line: number; image?: string; imageLine?: number; built: boolean }[] = [];
  let inside = false;
  let serviceIndent: number | undefined;
  let keyIndent: number | undefined;
  text.split(/\r?\n/).forEach((raw, i) => {
    if (!raw.trim() || raw.trimStart().startsWith('#')) return;
    const indent = raw.length - raw.trimStart().length;
    if (indent === 0) {
      inside = /^services\s*:\s*(#.*)?$/.test(raw);
      serviceIndent = keyIndent = undefined;
      return;
    }
    if (!inside) return;
    serviceIndent ??= indent;
    const key = /^\s*(["']?)([^"'\s:#][^"':#]*)\1\s*:(?:\s+(.*))?$/.exec(raw);
    if (indent === serviceIndent) {
      if (key) services.push({ name: key[2].trim(), line: i + 1, built: false });
      keyIndent = undefined;
      return;
    }
    const service = services.at(-1);
    if (!service || indent < serviceIndent) return;
    keyIndent ??= indent;
    if (indent !== keyIndent || !key) return;
    if (key[2] === 'build') service.built = true;
    if (key[2] === 'image' && key[3]) {
      let unknown = false;
      const image = yamlScalar(key[3]).replace(/\$\{?([A-Za-z_]\w*)(?:(:?-)([^}]*))?\}?/g, (_, _n: string, _op?: string, d?: string) => {
        if (d === undefined) unknown = true;
        return d ?? '';
      });
      if (!unknown) Object.assign(service, { image, imageLine: i + 1 });
    }
  });
  return services;
}

// a development or test file (compose.dev.yaml, values-test.yaml, k8s/overlays/dev/…): what it runs doesn't ship
const DEV_WORD = /(^|[._-])(dev|develop|development|local|test|tests|testing|ci|e2e)([._-]|$)/i;
const devFile = (file: string) =>
  file
    .replace(/\.ya?ml$/i, '')
    .split('/')
    .some((part) => DEV_WORD.test(part));

/** An image as written, pinned: none for a templated one (its tag unknown) or one without a tag. */
function runPins(image: string, base: Omit<Pin, 'product' | 'version' | 'what' | 'kind'>, catalogue: EolCatalogue): Pin[] {
  if (/\{\{|\$/.test(image)) return [];
  const { repo, tag } = splitImage(image);
  if (!tag) return [];
  return imagePins(repo, tag, { ...base, what: `image ${image}`, kind: 'image' }, catalogue);
}

/** Every Compose service's image that isn't built: its product and version, and the OS release its tag names. */
export function composePins(text: string, file: string, catalogue: EolCatalogue): Pin[] {
  const secondary = devFile(file);
  return composeServices(text).flatMap(({ name, image, imageLine, built }) =>
    built || !image ? [] : runPins(image, { file, line: imageLine, secondary, runs: { by: 'compose', name } }, catalogue),
  );
}

/**
 * Every image of a Kubernetes manifest: each YAML document with a top-level `apiVersion` and `kind` (a file may hold
 * several, split by `---`), its `image:` keys at any depth (containers, initContainers, a CronJob's template), with
 * the workload's kind and name. Not a YAML parser: a flow-style container (`{image: x}`) isn't read.
 */
export function kubernetesImages(text: string): { workload: string; image: string; line: number }[] {
  const images: { workload: string; image: string; line: number }[] = [];
  const lines = text.split(/\r?\n/);
  let start = 0;
  for (let i = 0; i <= lines.length; i++) {
    if (i < lines.length && !/^---(\s|$)/.test(lines[i])) continue;
    const doc = lines.slice(start, i);
    const offset = start;
    start = i + 1;
    const kind = doc.map((l) => /^kind:\s*["']?([\w.-]+)/.exec(l)?.[1]).find(Boolean);
    if (!kind || !doc.some((l) => /^apiVersion:/.test(l))) continue;
    const meta = doc.findIndex((l) => /^metadata:\s*(#.*)?$/.test(l));
    let name: string | undefined;
    for (let j = meta + 1; meta >= 0 && j < doc.length && !/^\S/.test(doc[j]); j++) {
      const m = /^ {1,4}name:\s*(.+)$/.exec(doc[j]);
      if (m) {
        name = yamlScalar(m[1]);
        break;
      }
    }
    doc.forEach((l, j) => {
      const m = /^\s*(?:-\s+)?image:\s*(\S.*)$/.exec(l);
      const image = m && yamlScalar(m[1]);
      if (image) images.push({ workload: name ? `${kind} ${name}` : kind, image, line: offset + j + 1 });
    });
  }
  return images;
}

/** Every image of a Kubernetes manifest: its product and version, and the OS release its tag names. */
export function kubernetesPins(text: string, file: string, catalogue: EolCatalogue): Pin[] {
  const secondary = devFile(file);
  return kubernetesImages(text).flatMap(({ workload, image, line }) =>
    runPins(image, { file, line, secondary, runs: { by: 'kubernetes', name: workload } }, catalogue),
  );
}

/**
 * The images of a Helm chart's values file: each block with `repository` and `tag` (and `registry`, when it names
 * one), as charts write them (`image: {repository: redis, tag: 7.2}`, `postgresql.image`), at the tag's line, or an
 * `image:` that is the whole reference (`image: redis:7.2`). A tag left empty (the chart's appVersion) isn't read.
 */
export function helmImages(text: string): { path: string; image: string; line: number }[] {
  type Block = { path: string; registry?: string; repository?: string; tag?: string; line?: number };
  const blocks = new Map<number, Block>();
  const images: { path: string; image: string; line: number }[] = [];
  const stack: { indent: number; key: string; line: number }[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    if (!raw.trim() || raw.trimStart().startsWith('#')) return;
    const m = /^(\s*)([\w.-]+):(?:\s+(.*))?$/.exec(raw);
    if (!m) return;
    const indent = m[1].length;
    while (stack.length && stack.at(-1)!.indent >= indent) stack.pop();
    const path = stack.map((s) => s.key).join('.');
    const value = m[3] === undefined ? '' : yamlScalar(m[3]);
    const parent = stack.at(-1)?.line ?? -1;
    if (value === '') stack.push({ indent, key: m[2], line: i });
    else if (m[2] === 'image' && /:/.test(value)) images.push({ path: path ? `${path}.image` : 'image', image: value, line: i + 1 });
    else if (['registry', 'repository', 'tag'].includes(m[2])) {
      const block = blocks.get(parent) ?? { path };
      blocks.set(parent, block);
      if (m[2] === 'tag') Object.assign(block, { tag: value.replace(/^v(?=\d)/, ''), line: i + 1 });
      else block[m[2] as 'registry' | 'repository'] = value;
    }
  });
  for (const b of blocks.values())
    if (b.repository && b.tag && b.line)
      images.push({ path: b.path, image: `${b.registry ? `${b.registry}/` : ''}${b.repository}:${b.tag}`, line: b.line });
  return images.sort((a, b) => a.line - b.line);
}

/** Every image of a Helm chart's values file: its product and version, and the OS release its tag names. */
export function helmPins(text: string, file: string, catalogue: EolCatalogue): Pin[] {
  const secondary = devFile(file);
  return helmImages(text).flatMap(({ path, image, line }) =>
    runPins(image, { file, line, secondary, runs: { by: 'helm', name: path } }, catalogue),
  );
}

// Dockerfile.<variant>, but not Dockerfile.fixture: a sample's stored copy (test/fixtures/), which nothing builds
const DOCKERFILE = /(^|\/)((Docker|Container)file(\.(?!fixture$)[^/]+)?|[^/]+\.(dockerfile|Dockerfile))$/;
// compose.yaml, docker-compose.yml, docker-compose.prod.yml, compose.override.yaml
const COMPOSE_FILE = /(^|\/)(docker-)?compose(\.[^/]+)?\.ya?ml$/i;
const DOTNET_PROJECT = /\.(cs|fs|vb)proj$/;

/**
 * Every pin in the repository: each project's runtime and frameworks, every Dockerfile's base images, every Compose
 * service's image. `files`: what
 * git sees (repository-relative); `read`: a file's text, undefined when it can't be read.
 */
export function collectPins(
  projects: ProjectSpec[],
  files: string[],
  read: (file: string) => string | undefined,
  catalogue: EolCatalogue,
): Pin[] {
  const products = packageProducts(catalogue);
  const known = new Set(catalogue.products.map((p) => p.name));
  const pins: Pin[] = [];
  const add = (p: Pin) => {
    if (known.has(p.product)) pins.push(p);
  };
  const inDir = (dir: string, name: string) => (dir === '.' ? name : `${dir}/${name}`);
  const framework = (
    eco: Ecosystem,
    name: string,
    version: string | undefined,
    dev: boolean,
    manifest: string,
    text: string,
    project: string,
  ) => {
    const product = products.get(keyOf(eco, name));
    if (!product || !version || !versionParts(version)) return;
    add({
      product,
      version,
      file: manifest,
      line: jsonKeyLine(text, name) ?? lineAt(text, text.search(new RegExp(`(^|[\\s"'])${escapeRegex(name)}\\b`, 'mi'))),
      what: name,
      kind: 'framework',
      secondary: dev,
      package: { name, version: version.replace(/^v/i, ''), ecosystem: eco === 'composer' ? 'packagist' : eco },
      project,
    });
  };

  for (const p of projects) {
    const dir = projectDir(p);
    const label = `${p.type} ${p.path}`;
    if (p.type === 'node') {
      for (const f of ['.nvmrc', '.node-version']) {
        const text = read(inDir(dir, f));
        const version = text !== undefined ? versionFile(text, true) : undefined;
        if (version)
          add({ product: 'nodejs', version, file: inDir(dir, f), line: 1, what: f, kind: 'runtime', secondary: false, project: label });
      }
      // the lockfiles are the root's; a workspace package (`member`, relative to it) has its own importer in pnpm's, and
      // in npm's the copies installed under its folder, else the hoisted ones
      const npmLock = parseJson<{ packages?: Record<string, { version?: string }>; dependencies?: Record<string, { version?: string }> }>(
        read(inDir(dir, 'package-lock.json')) ?? read(inDir(dir, 'npm-shrinkwrap.json')),
      );
      const pnpm = read(inDir(dir, 'pnpm-lock.yaml'));
      const members = nodeWorkspaces(dir, files, read).map((f) => (dir === '.' ? f : f.slice(dir.length + 1)));
      for (const member of ['.', ...members]) {
        const manifestFile = inDir(dir, member === '.' ? 'package.json' : `${member}/package.json`);
        const text = read(manifestFile);
        const pkg = parseJson<{
          engines?: { node?: string };
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        }>(text);
        if (!pkg || text === undefined) continue;
        if (typeof pkg.engines?.node === 'string')
          add({
            product: 'nodejs',
            range: { text: pkg.engines.node, dialect: 'npm' },
            file: manifestFile,
            line: jsonKeyLine(text, 'node', 'engines'),
            what: 'engines.node',
            kind: 'runtime',
            secondary: false,
            project: label,
          });
        const pnpmVersions = pnpm !== undefined ? pnpmDirectVersions(pnpm, member) : undefined;
        const versionOf = (name: string) =>
          (member !== '.' ? npmLock?.packages?.[`${member}/node_modules/${name}`]?.version : undefined) ??
          npmLock?.packages?.[`node_modules/${name}`]?.version ??
          (member === '.' ? npmLock?.dependencies?.[name]?.version : undefined) ??
          pnpmVersions?.get(name);
        for (const [deps, dev] of [
          [pkg.dependencies, false],
          [pkg.devDependencies, true],
        ] as const)
          for (const name of Object.keys(deps ?? {})) framework('npm', name, versionOf(name), dev, manifestFile, text, label);
      }
    } else if (p.type === 'php') {
      const manifestFile = inDir(dir, 'composer.json');
      const text = read(manifestFile);
      const manifest = parseJson<ComposerJson & { config?: { platform?: { php?: string } } }>(text);
      if (!manifest || text === undefined) continue;
      if (typeof manifest.require?.php === 'string')
        add({
          product: 'php',
          range: { text: manifest.require.php, dialect: 'composer' },
          file: manifestFile,
          line: jsonKeyLine(text, 'php', 'require'),
          what: 'require.php',
          kind: 'runtime',
          secondary: false,
          project: label,
        });
      if (typeof manifest.config?.platform?.php === 'string')
        add({
          product: 'php',
          version: manifest.config.platform.php,
          file: manifestFile,
          line: jsonKeyLine(text, 'php', 'platform'),
          what: 'config.platform.php',
          kind: 'runtime',
          secondary: false,
          project: label,
        });
      const lock = parseJson<ComposerLock>(read(inDir(dir, 'composer.lock')));
      for (const [name, locked] of lockedPackages(lock, manifest))
        if (locked.direct) framework('composer', name, locked.version, locked.dev, manifestFile, text, label);
    } else if (p.type === 'python') {
      const pv = read(inDir(dir, '.python-version'));
      const version = pv !== undefined ? versionFile(pv, false) : undefined;
      if (version)
        add({
          product: 'python',
          version,
          file: inDir(dir, '.python-version'),
          line: 1,
          what: '.python-version',
          kind: 'runtime',
          secondary: false,
          project: label,
        });
      // versions: uv.lock, Pipfile.lock, pinned requirements
      const versions = new Map<string, string>();
      const uvLock = read(inDir(dir, 'uv.lock'));
      if (uvLock !== undefined) for (const [n, v] of uvLockVersions(uvLock)) versions.set(n, v);
      const pipfileLock = read(inDir(dir, 'Pipfile.lock'));
      if (pipfileLock !== undefined)
        try {
          const { prod, dev } = parsePipfileLock(pipfileLock);
          for (const x of [...prod, ...dev]) if (!versions.has(normalizeName(x.name))) versions.set(normalizeName(x.name), x.version);
        } catch {
          // not JSON: no versions from it
        }
      for (const manifestName of ['pyproject.toml', 'Pipfile']) {
        const manifestFile = inDir(dir, manifestName);
        const text = read(manifestFile);
        if (text === undefined) continue;
        const m = pythonManifest(text);
        if (m.python)
          add({
            product: 'python',
            ...(m.python.exact ? { version: m.python.text } : { range: { text: m.python.text, dialect: m.python.dialect } }),
            file: manifestFile,
            line: m.python.line,
            what: m.python.what,
            kind: 'runtime',
            secondary: false,
            project: label,
          });
        for (const [names, dev] of [
          [m.prod, false],
          [m.dev, true],
        ] as const)
          for (const name of names) framework('pypi', name, versions.get(normalizeName(name)), dev, manifestFile, text, label);
      }
      const reqFiles = files.filter((f) => {
        const rel = dir === '.' ? f : f.startsWith(`${dir}/`) ? f.slice(dir.length + 1) : undefined;
        return rel !== undefined && (/^requirements[\w.-]*\.txt$/i.test(rel) || /^requirements\/[^/]+\.txt$/i.test(rel));
      });
      for (const f of reqFiles) {
        const text = read(f);
        if (text !== undefined)
          for (const pin of parsePinned(text)) framework('pypi', pin.name, pin.version, isDevRequirements(f), f, text, label);
      }
    } else if (p.type === 'wordpress') {
      const core = wordpressSite(dir, files, read).core;
      if (core)
        add({
          product: 'wordpress',
          version: core.version,
          file: core.file,
          line: core.line,
          what: 'WordPress core',
          kind: 'framework',
          secondary: false,
          // no purl type for WordPress: a generic one (Dependency-Track matches it by the CPE in the SBOM)
          package: {
            name: 'wordpress',
            version: core.version,
            ecosystem: 'wordpress',
            purl: `pkg:generic/wordpress@${encodeURIComponent(core.version)}`,
          },
          project: label,
        });
    } else {
      // dotnet: its project files (a solution: those under its folder), Directory.*.props there
      const projectFiles = DOTNET_PROJECT.test(p.path)
        ? [p.path]
        : files.filter((f) => DOTNET_PROJECT.test(f) && (dir === '.' || f.startsWith(`${dir}/`)));
      const props = files.filter((f) => /(^|\/)Directory\.(Build|Packages)\.props$/i.test(f) && (dir === '.' || f.startsWith(`${dir}/`)));
      const central = new Map<string, string>();
      for (const f of props) {
        const text = read(f) ?? '';
        for (const m of text.matchAll(/<PackageVersion\b([^>]*)>/gi)) {
          const name = /\bInclude="([^"]+)"/i.exec(m[1])?.[1];
          const version = /\bVersion="([^"]+)"/i.exec(m[1])?.[1];
          if (name && version) central.set(name.toLowerCase(), version);
        }
      }
      for (const f of [...projectFiles, ...props.filter((x) => /Build\.props$/i.test(x))]) {
        const text = read(f);
        if (text === undefined) continue;
        const test = isTestProject(text);
        for (const m of text.matchAll(/<TargetFrameworks?>([^<]+)<\/TargetFrameworks?>/gi))
          for (const tfm of m[1].split(';')) {
            const rt = frameworkRuntime(tfm);
            if (rt)
              add({
                product: rt.product,
                version: rt.version,
                file: f,
                line: lineAt(text, m.index),
                what: `TargetFramework ${tfm.trim()}`,
                kind: 'runtime',
                secondary: test,
                project: label,
              });
          }
        for (const m of text.matchAll(/<PackageReference\b([^>]*?)(\/>|>([\s\S]*?)<\/PackageReference>)/gi)) {
          const name = /\bInclude="([^"]+)"/i.exec(m[1])?.[1];
          if (!name) continue;
          const version =
            /\b(?:Version|VersionOverride)="([^"]+)"/i.exec(m[1])?.[1] ??
            /<Version>([^<]+)<\/Version>/i.exec(m[3] ?? '')?.[1] ??
            central.get(name.toLowerCase());
          const plain = version && /\d+(\.\d+)*/.exec(version)?.[0];
          framework('nuget', name, plain, test, f, text, label);
        }
      }
    }
  }

  for (const f of files.filter((x) => DOCKERFILE.test(x))) {
    const text = read(f);
    if (text !== undefined) for (const pin of dockerPins(text, f, catalogue)) add(pin);
  }
  for (const f of files.filter((x) => COMPOSE_FILE.test(x))) {
    const text = read(f);
    if (text !== undefined) for (const pin of composePins(text, f, catalogue)) add(pin);
  }
  // a chart's values beside its Chart.yaml; its templates aren't manifests until rendered
  const charts = files
    .filter((x) => /(^|\/)Chart\.ya?ml$/.test(x))
    .map((x) => x.slice(0, x.lastIndexOf('/') + 1))
    .sort((a, b) => b.length - a.length); // a subchart's own folder before its parent's
  const inChart = (f: string) => charts.find((dir) => f.startsWith(dir));
  for (const f of files.filter((x) => /\.ya?ml$/i.test(x) && !COMPOSE_FILE.test(x))) {
    const dir = inChart(f);
    const text = dir === undefined || /^values([.-][^/]*)?\.ya?ml$/i.test(f.slice(dir.length)) ? read(f) : undefined;
    if (text === undefined) continue;
    if (dir !== undefined) for (const pin of helmPins(text, f, catalogue)) add(pin);
    else if (/^apiVersion:/m.test(text) && /^kind:/m.test(text)) for (const pin of kubernetesPins(text, f, catalogue)) add(pin);
  }
  return pins;
}

// ---------- the pins checked

export interface EolHit {
  pin: Pin;
  product: EolProduct;
  /** the release the pin runs, or for a range the newest it allows */
  release: EolRelease;
  /** behind: a supported release, but not its latest version (BEHIND_PRODUCTS only) */
  status: Exclude<EolStatus, 'supported'> | 'behind';
  step?: EolRelease;
  latest?: EolRelease;
}

/**
 * The products whose security fixes come only as a line's next release, for every line still supported: a version
 * behind its line's latest lacks them. WordPress: every line from 4.7 gets them (endoflife.date gives those lines no
 * end of life), each as a minor release of that line.
 */
export const BEHIND_PRODUCTS = new Set(['wordpress']);

/**
 * A version the catalogue's lines are finer than ("7" for 7.0, 7.2, 7.4): the line to name when every line it covers
 * is past or near its end of life (of those, the one whose end of life comes last: mongo:6 is 6.0, ended 2025, not the
 * rapid 6.3, ended 2023), null when one is supported, undefined when it covers none.
 */
function coarseRelease(product: EolProduct, version: string, today: string): EolRelease | null | undefined {
  const v = versionParts(version);
  if (!v) return undefined;
  const covered = product.releases.filter((r) => {
    const p = versionParts(r.name);
    return p && p.length > v.length && v.every((x, i) => x === p[i]);
  });
  if (!covered.length) return undefined;
  if (covered.some((r) => statusOf(r, today) === 'supported')) return null;
  return covered.reduce((a, b) => ((b.eolFrom ?? '') > (a.eolFrom ?? '') ? b : a));
}

/**
 * The pins past their end of life or ending within SOON_DAYS, and those of BEHIND_PRODUCTS behind their line's latest
 * version (not an image's: its tag follows the line). A version coarser than the catalogue's lines (redis:7, whose
 * lines are 7.0, 7.2 and 7.4; rabbitmq:3) is judged as a range: only when every line it covers is past or near its end
 * of life, as the tag may pull any of them (mongo:7 is 7.0, a supported line, not the rapid 7.3 the catalogue also
 * lists). Versions and ranges the catalogue can't place are skipped.
 */
export function evaluatePins(pins: Pin[], catalogue: EolCatalogue, today: string): EolHit[] {
  const byName = new Map(catalogue.products.map((p) => [p.name, p]));
  const hits: EolHit[] = [];
  for (const pin of pins) {
    const product = byName.get(pin.product);
    if (!product) continue;
    let release: EolRelease | undefined;
    if (pin.version !== undefined) {
      const found = releaseFor(product, pin.version) ?? coarseRelease(product, pin.version, today);
      if (found === null) continue; // a supported line among those the version covers
      release = found;
    } else if (pin.range) {
      const range = parseRange(pin.range.text, pin.range.dialect);
      if (!range) continue;
      const allowed = product.releases.filter((r) => {
        const v = versionParts(r.latest ?? r.name);
        return v && satisfies(v, range);
      });
      // a supported release allowed: the range isn't the problem
      if (!allowed.length || allowed.some((r) => statusOf(r, today) === 'supported')) continue;
      release = allowed.find((r) => statusOf(r, today) === 'ending') ?? allowed[0];
    }
    if (!release) continue;
    const status = statusOf(release, today);
    if (status === 'supported') {
      const version = pin.version !== undefined ? versionParts(pin.version) : undefined;
      const latest = release.latest !== undefined ? versionParts(release.latest) : undefined;
      // an image's tag (wordpress:6.8) moves to the line's latest by itself: only what the repository fixes is behind
      if (BEHIND_PRODUCTS.has(product.name) && pin.kind !== 'image' && version && latest && compareParts(version, latest) < 0)
        hits.push({ pin, product, release, status: 'behind', ...targetsFor(product, release, today) });
      continue;
    }
    hits.push({ pin, product, release, status, ...targetsFor(product, release, today) });
  }
  return hits;
}
