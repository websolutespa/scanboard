/**
 * Where a repository's settings live: scanboard.json at its root (optional), merged over defaults, with the findings
 * accepted on purpose (its "suppressions") and those waiting for a person ("escalations"): one file, so scanboard adds one
 * file to a repository. The projects
 * in the repository (node, python, dotnet, php: `projects`, else detected from the files git sees) decide the defaults that
 * depend on them: areas, the paths CodeQL skips, the Semgrep rulesets. Every scanner reads it, so a repository changes
 * behaviour here, never in the code.
 *
 * Kept free of side effects except reading the file and listing the files git sees, so the rules can be tested
 * (test/config.test.ts).
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, posix, relative, resolve } from 'node:path';
import { isTestProject } from './dotnet.mjs';
import type { Escalation, Suppression } from './findings.mjs';
import type { Manifest } from './node-lock.mjs';
import { byCodeUnit, cutComment, trimEnd } from './text.mjs';

/** settings and suppressions, at the repository root */
export const CONFIG_FILE = 'scanboard.json';
export const SCHEMA_FILE = 'scanboard.schema.json';

/** This scanboard's version, from its package.json (one folder up from src/ and dist/ alike). */
export const SCANBOARD_VERSION = (JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')) as { version: string })
  .version;

/** scanboard installed in this project (a dev dependency), not only run through npx or a global install. */
export const installedIn = (root: string) => existsSync(join(root, 'node_modules', '@websolutespa', 'scanboard', 'package.json'));

/**
 * The `$schema` a project's file should carry: from node_modules when scanboard is installed in the project (it follows
 * every update), otherwise from unpkg, pinned to this version.
 */
export const schemaUrl = (root: string) =>
  installedIn(root)
    ? `./node_modules/@websolutespa/scanboard/${SCHEMA_FILE}`
    : `https://unpkg.com/@websolutespa/scanboard@${SCANBOARD_VERSION}/${SCHEMA_FILE}`;

/**
 * What to change in a file's `$schema`, if anything: undefined when it's the expected one, or one scanboard didn't write
 * (another path or URL is the project's choice). Advice when it's missing, or scanboard's but stale: a pinned unpkg
 * URL of another version, unpkg though scanboard is installed here, or node_modules though it no longer is.
 */
export function schemaAdvice(current: unknown, expected: string): string | undefined {
  if (current === expected) return undefined;
  const pin = /^https:\/\/unpkg\.com\/@websolutespa\/scanboard@([^/]+)\//;
  const fix = `"$schema": "${expected}"`;
  if (current === undefined) return `no "$schema", so your editor neither completes nor checks it: add ${fix}`;
  if (typeof current !== 'string') return undefined;
  const pinned = pin.exec(current)?.[1];
  if (expected.startsWith('./node_modules/') && pinned)
    return `"$schema" is pinned to ${pinned} on unpkg, but scanboard is installed here: ${fix} follows every update`;
  if (pinned && pin.test(expected)) return `"$schema" is pinned to ${pinned}, this scanboard is ${SCANBOARD_VERSION}: ${fix}`;
  if (current.startsWith('./node_modules/@websolutespa/scanboard/'))
    return `"$schema" reads node_modules, but scanboard isn't installed here: ${fix}`;
  return undefined;
}

export const ALL_CHECKS = ['audit', 'eol', 'image', 'secrets', 'iac', 'semgrep', 'codeql', 'sonarqube'] as const;
export const DEFAULT_CHECKS = [...ALL_CHECKS];
/** The checks 0.10.0 merged into one: a config naming them says so, rather than "unknown". */
export const RENAMED_CHECKS: Record<string, (typeof ALL_CHECKS)[number]> = { scout: 'image', trivy: 'image' };

/** The image check's scanners: Docker Scout (when its plugin is installed) and Trivy, both by default. */
export const IMAGE_SCANNERS = ['scout', 'trivy'] as const;
export type ImageScanner = (typeof IMAGE_SCANNERS)[number];

export const PROJECT_TYPES = ['node', 'python', 'dotnet', 'php', 'wordpress'] as const;
export type ProjectType = (typeof PROJECT_TYPES)[number];
/** A project in the repository: its type, and its folder (`.` for the root), or for dotnet a solution or project file. */
export interface ProjectSpec {
  type: ProjectType;
  path: string;
}

export interface Allowlist {
  description: string;
  /** regular expressions on paths as gitleaks reports them (either slash) */
  paths: string[];
  /** globs (globToRegex): `*` within a name, `**` across folders, the rest literal; matched from any folder */
  files?: string[];
  /** gitleaks rule IDs: only these are skipped there (gitleaks' targetRules); default every rule */
  rules?: string[];
}

/** A Docker image the image checks read, and how `scanboard --build` builds it. */
export interface ImageSpec {
  /** default (one image only) <folder>:latest, or <folder>:local when only that exists (scannedImages) */
  name?: string;
  context: string;
  dockerfile?: string;
  /** extra `docker build` arguments, e.g. ["--secret", "id=npm_token,env=NPM_TOKEN"] */
  buildArgs: string[];
}

export interface ScanboardConfig {
  /** git-ignored folder for every scanner's output: <dataDir>/security, /codeql, /gitleaks, /semgrep, /sonarqube */
  dataDir: string;
  /** the projects in the repository; when not set, detected at each run (detectProjects) */
  projects?: ProjectSpec[];
  /** the checks `scanboard` runs when none is named */
  checks: (typeof ALL_CHECKS)[number][];
  /** the images the image check and the image secret scan read: one (the file's object), or several (its list) */
  image: ImageSpec[];
  /** what the image check runs on them: Scout sends the image's package list to Docker, Trivy nothing */
  imageScanners: ImageScanner[];
  /** path prefixes (or, for tests, also file names) that decide a finding's area, hence its urgency */
  areas: { app: string[]; scripts: string[]; tests: string[] };
  /** env files whose secret values gitleaks also looks for elsewhere; default: every .env* but examples */
  envFiles?: string[];
  gitleaks: { allowlists: Allowlist[] };
  semgrep: { configs: string[] };
  codeql: {
    pathsIgnore: string[];
    packCheckDays: number;
    /** also run each language's code-quality suite: its findings are quality findings; default: on */
    quality: boolean;
  };
  sonarqube: {
    /** globs (SonarQube's: `**` across folders) of tracked files SonarQube leaves out; git-ignored ones are already out */
    exclusions: string[];
    /** leave the server running after a scan that started it (faster next scans, its web UI); default: stop it */
    keepServer: boolean;
    /** coverage reports the tests wrote (LCOV or Cobertura), imported into the analysis; default: each project's coverage/lcov.info */
    coverage: string[];
  };
  /** where `scanboard sbom --upload` sends the SBOMs (dependency-track.mts); not set: nowhere */
  dependencyTrack?: { url: string; tags: string[]; parent?: string };
  /** the licence policy audit applies to the production dependencies (licences.mts); none: licences aren't read */
  licences?: { deny: string[]; packages: Record<string, string> };
  /** findings accepted on purpose, as written: applySuppressions (findings.mts) reports an invalid entry, doesn't stop */
  suppressions: Suppression[];
  /** findings waiting for a person (rotate a key, accept a risk), as written: applyEscalations reports an invalid entry */
  escalations: Escalation[];
}

export const DEFAULTS: ScanboardConfig = {
  dataDir: '.scanboard',
  checks: [...DEFAULT_CHECKS],
  image: [{ context: '.', buildArgs: [] }],
  imageScanners: [...IMAGE_SCANNERS],
  areas: {
    app: ['src/', 'app/', 'pages/', 'components/', 'lib/', 'middleware.ts', 'middleware.js', 'proxy.ts', 'proxy.js'],
    scripts: ['scripts/'],
    tests: ['test/', 'tests/', '__tests__/', 'e2e/'],
  },
  gitleaks: { allowlists: [] },
  semgrep: { configs: ['p/default', 'p/security-audit', 'p/owasp-top-ten', 'p/dockerfile'] },
  codeql: { pathsIgnore: ['node_modules', '.next'], packCheckDays: 14, quality: true },
  sonarqube: { exclusions: [], keepServer: false, coverage: ['coverage/lcov.info'] },
  suppressions: [],
  escalations: [],
};

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStrings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

/** The settings a file asks for, over the defaults. Throws with every problem found (an unknown key is a typo). */
export function parseConfig(raw: unknown): ScanboardConfig {
  if (!isObject(raw)) throw new Error(`${CONFIG_FILE} must be a JSON object`);
  const problems: string[] = [];
  const known = (o: Json, keys: string[], where: string) => {
    for (const k of Object.keys(o)) if (!keys.includes(k) && k !== '$schema') problems.push(`unknown setting "${where}${k}"`);
  };
  known(
    raw,
    [
      'dataDir',
      'projects',
      'checks',
      'image',
      'imageScanners',
      'areas',
      'envFiles',
      'gitleaks',
      'semgrep',
      'codeql',
      'sonarqube',
      'dependencyTrack',
      'licences',
      'suppressions',
      'escalations',
    ],
    '',
  );
  const c: ScanboardConfig = structuredClone(DEFAULTS);

  if (raw.projects !== undefined) {
    const list = raw.projects;
    const ok =
      Array.isArray(list) &&
      list.every(
        (p) =>
          isObject(p) &&
          Object.keys(p).every((k) => k === 'type' || k === 'path') &&
          (PROJECT_TYPES as readonly unknown[]).includes(p.type) &&
          typeof p.path === 'string' &&
          p.path.trim() !== '' &&
          !/^([\\/]|[a-zA-Z]:)/.test(p.path) &&
          !p.path.split(/[\\/]/).includes('..'),
      );
    if (!ok)
      problems.push(
        `"projects" must be a list of { "type": ${PROJECT_TYPES.map((t) => `"${t}"`).join(' | ')}, "path": "a folder or file inside the repository" }`,
      );
    else c.projects = (list as ProjectSpec[]).map((p) => ({ type: p.type, path: normalizePath(p.path) }));
  }

  if (raw.dataDir !== undefined) {
    if (typeof raw.dataDir !== 'string' || !raw.dataDir.trim() || raw.dataDir.startsWith('/') || raw.dataDir.includes('..'))
      problems.push('"dataDir" must be a folder inside the project, e.g. ".scanboard"');
    else c.dataDir = trimEnd(raw.dataDir.replace(/\\/g, '/'), '/');
  }
  if (raw.checks !== undefined) {
    const renamed = isStrings(raw.checks) ? [...new Set(raw.checks.filter((x) => x in RENAMED_CHECKS))] : [];
    if (renamed.length)
      problems.push(
        `"checks": ${renamed.map((x) => `"${x}"`).join(' and ')} ${renamed.length > 1 ? 'are' : 'is'} now "image", which runs Docker Scout and Trivy on the image: list "image" instead (and "imageScanners" to run only one of them)`,
      );
    else if (!isStrings(raw.checks) || !raw.checks.length || raw.checks.some((x) => !(ALL_CHECKS as readonly string[]).includes(x)))
      problems.push(`"checks" must list some of ${ALL_CHECKS.join(', ')}`);
    else c.checks = ALL_CHECKS.filter((x) => (raw.checks as string[]).includes(x));
  }
  if (raw.imageScanners !== undefined) {
    const list = raw.imageScanners;
    if (!isStrings(list) || !list.length || list.some((x) => !(IMAGE_SCANNERS as readonly string[]).includes(x)))
      problems.push(`"imageScanners" must list some of ${IMAGE_SCANNERS.join(', ')}`);
    else c.imageScanners = IMAGE_SCANNERS.filter((x) => list.includes(x));
  }
  if (raw.image !== undefined) {
    // one image (an object), or several (a list of them, each with its own name: the default one can't be shared)
    const many = Array.isArray(raw.image);
    const entries: unknown[] = many ? (raw.image as unknown[]) : [raw.image];
    if (many && !entries.length) problems.push('"image" must be an image, or a list of images');
    const images: ImageSpec[] = [];
    entries.forEach((entry, i) => {
      const at = many ? `image[${i}]` : 'image';
      if (!isObject(entry)) {
        problems.push(`"${at}" must be an object${many ? '' : ', or a list of them'}`);
        return;
      }
      known(entry, ['name', 'context', 'dockerfile', 'buildArgs'], `${at}.`);
      const image: ImageSpec = { context: '.', buildArgs: [] };
      for (const k of ['name', 'context', 'dockerfile'] as const) {
        const v = entry[k];
        if (v === undefined) continue;
        if (typeof v !== 'string' || !v.trim()) problems.push(`"${at}.${k}" must be a non-empty string`);
        else image[k] = v;
      }
      if (entry.buildArgs !== undefined) {
        if (!isStrings(entry.buildArgs)) problems.push(`"${at}.buildArgs" must be a list of strings`);
        else image.buildArgs = entry.buildArgs;
      }
      if (many && entry.name === undefined) problems.push(`"${at}.name" is needed: in a list, each image has its own name`);
      images.push(image);
    });
    const names = images.map((x) => x.name).filter(Boolean);
    const twice = names.find((n, i) => names.indexOf(n) !== i);
    if (twice) problems.push(`"image" names ${twice} twice: each image once`);
    if (images.length) c.image = images;
  }
  if (raw.areas !== undefined) {
    if (!isObject(raw.areas)) problems.push('"areas" must be an object');
    else {
      known(raw.areas, ['app', 'scripts', 'tests'], 'areas.');
      for (const k of ['app', 'scripts', 'tests'] as const) {
        const v = raw.areas[k];
        if (v === undefined) continue;
        if (!isStrings(v)) problems.push(`"areas.${k}" must be a list of path prefixes`);
        else c.areas[k] = v.map((p) => p.replace(/\\/g, '/'));
      }
    }
  }
  if (raw.envFiles !== undefined) {
    if (!isStrings(raw.envFiles)) problems.push('"envFiles" must be a list of file names');
    else c.envFiles = raw.envFiles;
  }
  if (raw.gitleaks !== undefined) {
    if (!isObject(raw.gitleaks)) problems.push('"gitleaks" must be an object');
    else {
      known(raw.gitleaks, ['allowlists'], 'gitleaks.');
      const a = raw.gitleaks.allowlists;
      if (a !== undefined) {
        const optional = (v: unknown) => v === undefined || (isStrings(v) && v.length > 0);
        const ok =
          Array.isArray(a) &&
          a.every(
            (x) =>
              isObject(x) &&
              typeof x.description === 'string' &&
              optional(x.paths) &&
              optional(x.files) &&
              optional(x.rules) &&
              (x.paths !== undefined || x.files !== undefined),
          );
        if (!ok)
          problems.push(
            '"gitleaks.allowlists" must be a list of { "description": "...", "paths": ["regex", ...] and/or "files": ["glob", ...], optionally "rules": ["rule-id", ...] }',
          );
        else {
          for (const x of a as Allowlist[])
            for (const p of x.paths ?? [])
              try {
                new RegExp(p);
              } catch {
                problems.push(`"gitleaks.allowlists": not a regular expression: ${p}`);
              }
          c.gitleaks.allowlists = (a as Allowlist[]).map((x) => ({
            description: x.description,
            paths: x.paths ?? [],
            ...(x.files ? { files: x.files } : {}),
            ...(x.rules ? { rules: x.rules } : {}),
          }));
        }
      }
    }
  }
  if (raw.semgrep !== undefined) {
    if (!isObject(raw.semgrep)) problems.push('"semgrep" must be an object');
    else {
      known(raw.semgrep, ['configs'], 'semgrep.');
      const v = raw.semgrep.configs;
      if (v !== undefined) {
        if (!isStrings(v) || !v.length || v.some((x) => !/^p\/[\w.-]+$/.test(x)))
          problems.push('"semgrep.configs" must list registry rulesets, e.g. ["p/default"]');
        else c.semgrep.configs = v;
      }
    }
  }
  if (raw.codeql !== undefined) {
    if (!isObject(raw.codeql)) problems.push('"codeql" must be an object');
    else {
      known(raw.codeql, ['pathsIgnore', 'packCheckDays', 'quality'], 'codeql.');
      if (raw.codeql.pathsIgnore !== undefined) {
        if (!isStrings(raw.codeql.pathsIgnore)) problems.push('"codeql.pathsIgnore" must be a list of paths');
        else c.codeql.pathsIgnore = raw.codeql.pathsIgnore;
      }
      const d = raw.codeql.packCheckDays;
      if (d !== undefined) {
        if (typeof d !== 'number' || !Number.isInteger(d) || d < 1)
          problems.push('"codeql.packCheckDays" must be a whole number of days, 1 or more');
        else c.codeql.packCheckDays = d;
      }
      if (raw.codeql.quality !== undefined) {
        if (typeof raw.codeql.quality !== 'boolean') problems.push('"codeql.quality" must be true or false');
        else c.codeql.quality = raw.codeql.quality;
      }
    }
  }
  if (raw.sonarqube !== undefined) {
    if (!isObject(raw.sonarqube)) problems.push('"sonarqube" must be an object');
    else {
      known(raw.sonarqube, ['exclusions', 'keepServer', 'coverage'], 'sonarqube.');
      const x = raw.sonarqube.exclusions;
      if (x !== undefined) {
        // SonarQube reads them as one comma-separated property: a comma would split a glob in two
        if (!isStrings(x) || x.some((p) => !p.trim() || p.includes(',')))
          problems.push('"sonarqube.exclusions" must be a list of globs (no commas), e.g. ["test/fixtures/**"]');
        else c.sonarqube.exclusions = x.map((p) => p.trim().replace(/\\/g, '/'));
      }
      const k = raw.sonarqube.keepServer;
      if (k !== undefined) {
        if (typeof k !== 'boolean') problems.push('"sonarqube.keepServer" must be true or false');
        else c.sonarqube.keepServer = k;
      }
      const cov = raw.sonarqube.coverage;
      if (cov !== undefined) {
        if (!isStrings(cov) || cov.some((p) => !p.trim() || isAbsolute(p.trim()) || p.includes('..')))
          problems.push('"sonarqube.coverage" must be a list of paths in the project, e.g. ["coverage/lcov.info"]');
        else c.sonarqube.coverage = cov.map((p) => p.trim().replace(/\\/g, '/'));
      }
    }
  }
  if (raw.licences !== undefined) {
    const l = raw.licences;
    if (!isObject(l)) problems.push('"licences" must be an object: { "deny": ["GPL-*", "AGPL-*"] }');
    else {
      known(l, ['deny', 'packages'], 'licences.');
      const deny = l.deny;
      const packages = l.packages ?? {};
      const pattern = /^[A-Za-z0-9.+:*-]+$/;
      if (!isStrings(deny) || !deny.length || deny.some((d) => !pattern.test(d.trim())))
        problems.push('"licences.deny" must list SPDX licence identifiers, * for any run of characters, e.g. ["GPL-*", "AGPL-*"]');
      const reasons = isObject(packages) ? Object.entries(packages) : [];
      if (!isObject(packages) || reasons.some(([name, why]) => !name.trim() || typeof why !== 'string' || why.trim().length < 10))
        problems.push(
          '"licences.packages" must map package names (or patterns, * for any run) to why each is accepted: { "some-lib": "dual-licensed: we bought the commercial licence" }',
        );
      else if (isStrings(deny) && deny.length)
        c.licences = {
          deny: deny.map((d) => d.trim()),
          packages: Object.fromEntries(reasons.map(([n, w]) => [n.trim(), String(w).trim()])),
        };
    }
  }
  if (raw.dependencyTrack !== undefined) {
    const dt = raw.dependencyTrack;
    if (!isObject(dt)) problems.push('"dependencyTrack" must be an object: { "url": "https://…" }');
    else {
      known(dt, ['url', 'tags', 'parent'], 'dependencyTrack.');
      let url: URL | undefined;
      try {
        url = typeof dt.url === 'string' ? new URL(dt.url) : undefined;
      } catch {
        url = undefined;
      }
      // the key goes in a header, never in the URL (doctor warns of plain http beyond this machine)
      if (!url || !/^https?:$/.test(url.protocol) || url.username || url.password)
        problems.push('"dependencyTrack.url" must be the API server\'s URL, e.g. "https://dtrack.example.com" (no credentials in it)');
      const tags = dt.tags ?? [];
      if (!isStrings(tags) || tags.some((t) => !t.trim() || t.includes(',')))
        problems.push('"dependencyTrack.tags" must be a list of tags (no commas), e.g. ["client-acme"]');
      if (dt.parent !== undefined && (typeof dt.parent !== 'string' || !dt.parent.trim()))
        problems.push('"dependencyTrack.parent" must be the name of a project in Dependency-Track');
      if (url && isStrings(tags))
        c.dependencyTrack = {
          url: String(dt.url).replace(/\/+$/, ''),
          tags: tags.map((t) => t.trim()),
          ...(typeof dt.parent === 'string' && dt.parent.trim() ? { parent: dt.parent.trim() } : {}),
        };
    }
  }
  // only its shape stops the run: an entry's own problems (no reason, a bad ID) are listed in the report
  if (raw.suppressions !== undefined) {
    if (!Array.isArray(raw.suppressions) || !raw.suppressions.every(isObject))
      problems.push('"suppressions" must be a list of entries ({ "id", "reason", "expires" })');
    else c.suppressions = raw.suppressions as unknown as Suppression[];
  }
  if (raw.escalations !== undefined) {
    if (!Array.isArray(raw.escalations) || !raw.escalations.every(isObject))
      problems.push('"escalations" must be a list of entries ({ "id", "action", "owner", "since" })');
    else c.escalations = raw.escalations as unknown as Escalation[];
  }
  if (problems.length) throw new Error(`${CONFIG_FILE}: ${problems.join('; ')}`);
  return c;
}

/** A repository-relative path: forward slashes, no `./` or trailing slash, `.` for the root. */
export function normalizePath(p: string): string {
  const n = trimEnd(posix.normalize(p.replace(/\\/g, '/')), '/');
  return n === '' || n === './' ? '.' : n.replace(/^\.\//, '');
}

// ---------- the projects in a repository

/** `a` is `b` or a folder above it (`.` is above everything). */
const covers = (a: string, b: string) => a === '.' || a === b || b.startsWith(`${a}/`);

const NODE_MARKER = /^package\.json$/;
const PHP_MARKER = /^composer\.json$/;
const PYTHON_MARKER = /^(pyproject\.toml|uv\.lock|Pipfile|Pipfile\.lock|setup\.py|requirements[\w.-]*\.txt)$/;
const SOLUTION = /\.slnx?$/;
const DOTNET_PROJECT = /\.(cs|fs|vb)proj$/;
/** a WordPress site's folder: the one with wp-includes/version.php, or with wp-content/ and plugins or themes in it */
const WORDPRESS_MARKER = /^(?:(.+)\/)?(?:wp-includes\/version\.php|wp-content\/(?:plugins|mu-plugins|themes)\/.+)$/;

/**
 * The projects in a repository, from the paths of the files git sees (so nothing git-ignored: no node_modules, .venv,
 * bin). node: a folder with package.json; python: a folder with pyproject.toml, uv.lock, a Pipfile, setup.py or
 * requirements files (also a requirements/ folder of them); php: a folder with composer.json; a folder of one of these
 * types inside another of the same type is part of it (a workspace package, a sub-package, a path repository). dotnet: each solution, and each project file no solution in its
 * folder or above covers. wordpress: a folder with wp-includes/version.php, or with plugins or themes in wp-content/
 * (WordPress installed by hand or by its own updater: in Composer, roots/wordpress or wpackagist, it's a php project);
 * nothing in its core (wp-admin, wp-includes: the libraries WordPress bundles) is a project of its own. Sorted by
 * path, then type.
 */
export function detectProjects(files: string[]): ProjectSpec[] {
  const dirs: Record<'node' | 'python' | 'php' | 'wordpress', Set<string>> = {
    node: new Set(),
    python: new Set(),
    php: new Set(),
    wordpress: new Set(),
  };
  const solutions: string[] = [];
  const projectFiles: string[] = [];
  for (const raw of files) {
    const f = normalizePath(raw);
    const dir = posix.dirname(f) === '.' ? '.' : posix.dirname(f);
    const name = posix.basename(f);
    const wp = WORDPRESS_MARKER.exec(f);
    if (wp) dirs.wordpress.add(wp[1] ?? '.');
    if (NODE_MARKER.test(name)) dirs.node.add(dir);
    else if (PYTHON_MARKER.test(name)) dirs.python.add(dir);
    else if (PHP_MARKER.test(name)) dirs.php.add(dir);
    else if (/\.txt$/.test(name) && posix.basename(dir) === 'requirements')
      dirs.python.add(posix.dirname(dir) === '.' ? '.' : posix.dirname(dir));
    else if (SOLUTION.test(name)) solutions.push(f);
    else if (DOTNET_PROJECT.test(name)) projectFiles.push(f);
  }
  const outermost = (set: Set<string>) => {
    const sorted = [...set].sort((a, b) =>
      a === '.' ? -1 : b === '.' ? 1 : a.split('/').length - b.split('/').length || a.localeCompare(b),
    );
    const kept: string[] = [];
    for (const d of sorted) if (!kept.some((k) => covers(k, d))) kept.push(d);
    return kept;
  };
  const solutionDirs = solutions.map((s) => (posix.dirname(s) === '.' ? '.' : posix.dirname(s)));
  const sites = outermost(dirs.wordpress);
  const core = sites.flatMap(wordpressCore);
  const found: ProjectSpec[] = [
    ...outermost(dirs.node).map((path) => ({ type: 'node' as const, path })),
    ...outermost(dirs.python).map((path) => ({ type: 'python' as const, path })),
    ...outermost(dirs.php).map((path) => ({ type: 'php' as const, path })),
    ...sites.map((path) => ({ type: 'wordpress' as const, path })),
    ...solutions.map((path) => ({ type: 'dotnet' as const, path })),
    ...projectFiles
      .filter((p) => !solutionDirs.some((d) => covers(d, posix.dirname(p) === '.' ? '.' : posix.dirname(p))))
      .map((path) => ({ type: 'dotnet' as const, path })),
  ];
  return found
    .filter((p) => !core.some((c) => covers(c, projectDir(p))))
    .sort((a, b) => a.path.localeCompare(b.path) || a.type.localeCompare(b.type));
}

/** A WordPress site's core folders (`dir`: the site's): WordPress's own code and the libraries it bundles. */
export const wordpressCore = (dir: string) => ['wp-admin', 'wp-includes'].map((x) => (dir === '.' ? x : `${dir}/${x}`));

/** The files git sees in the repository (tracked, and untracked but not ignored); outside git, the root's own files. */
export function repositoryFiles(root: string): string[] {
  const r = spawnSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (r.status === 0) return r.stdout.split('\0').filter(Boolean);
  try {
    return readdirSync(root);
  } catch {
    return [];
  }
}

const readOrUndefined = (path: string) => {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return undefined;
  }
};

/** The root package.json and each workspace's (yarn's lockfile doesn't tell their dev dependencies apart). */
export function nodeManifests(dir: string): Manifest[] {
  const root = readOrUndefined(join(dir, 'package.json'));
  if (!root) return [];
  let pkg: Manifest & { workspaces?: string[] | { packages?: string[] } };
  try {
    pkg = JSON.parse(root) as typeof pkg;
  } catch {
    return [];
  }
  const patterns = Array.isArray(pkg.workspaces) ? pkg.workspaces : (pkg.workspaces?.packages ?? []);
  const folders = new Set<string>();
  for (const pattern of patterns) {
    // "packages/*" and "apps/web": what workspaces use; "**" is searched to any depth
    const parts = pattern.replace(/\/$/, '').split('/');
    const walk = (base: string, i: number) => {
      if (i === parts.length) return folders.add(base);
      const part = parts[i];
      if (part === '**') {
        walk(base, i + 1);
        for (const e of subfolders(base)) walk(join(base, e), i);
      } else if (part.includes('*')) {
        const re = new RegExp(`^${part.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
        for (const e of subfolders(base)) if (re.test(e)) walk(join(base, e), i + 1);
      } else walk(join(base, part), i + 1);
    };
    walk(dir, 0);
  }
  const workspaces = [...folders].flatMap((f) => {
    try {
      return [JSON.parse(readOrUndefined(join(f, 'package.json')) ?? 'null') as Manifest].filter(Boolean);
    } catch {
      return [];
    }
  });
  return [pkg, ...workspaces];
}
const subfolders = (dir: string) => {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && e.name !== 'node_modules' && !e.name.startsWith('.'))
      .map((e) => e.name);
  } catch {
    return [];
  }
};

/** The folder of a project: itself, or for a dotnet solution or project file, the folder it's in. */
export const projectDir = (p: ProjectSpec) =>
  p.type === 'dotnet' && /\.(slnx?|(cs|fs|vb)proj)$/.test(p.path) ? (posix.dirname(p.path) === '.' ? '.' : posix.dirname(p.path)) : p.path;

/** The folders of the .NET test projects under the dotnet projects (isTestProject on each project file's text). */
export function dotnetTestDirs(root: string, files: string[], projects: ProjectSpec[]): string[] {
  const dirs = projects.filter((p) => p.type === 'dotnet').map(projectDir);
  const found = new Set<string>();
  for (const raw of files) {
    const f = normalizePath(raw);
    if (!DOTNET_PROJECT.test(f) || !dirs.some((d) => covers(d, f))) continue;
    let text = '';
    try {
      text = readFileSync(join(root, f), 'utf8');
    } catch {
      continue;
    }
    if (isTestProject(text)) found.add(posix.dirname(f) === '.' ? '.' : posix.dirname(f));
  }
  return [...found].sort(byCodeUnit);
}

const NODE_APP = DEFAULTS.areas.app;

/** Semgrep's registry ruleset for GitHub Actions workflows: among the defaults of a repository that has some. */
export const WORKFLOWS_RULESET = 'p/github-actions';

/**
 * Whether the repository has GitHub Actions workflows: a .yml or .yaml file in .github/workflows. Then Semgrep runs
 * p/github-actions too (unless semgrep.configs is set) and CodeQL analyzes the workflows as a language of their own
 * (codeql-languages.mts): what runs in CI has the repository's secrets and can publish its releases.
 */
export function hasWorkflows(root: string): boolean {
  try {
    return readdirSync(join(root, '.github', 'workflows')).some((f) => /\.ya?ml$/i.test(f));
  } catch {
    return false;
  }
}

/**
 * The defaults that depend on the projects: areas, the paths CodeQL skips, the Semgrep rulesets, the coverage reports
 * SonarQube imports. For a node project at the root (and for no project at all) they are 0.2.0's DEFAULTS, unchanged.
 * `workflows`: the repository has GitHub Actions workflows (hasWorkflows), so Semgrep gets their ruleset too.
 * The coverage report is each project's coverage/lcov.info, whatever its language: where Vitest and Jest write it with
 * the lcov reporter; coverage.py, coverlet and ReportGenerator write LCOV where they're told. `./` in areas.app means
 * "everything not matched otherwise" (a python, dotnet or php project at the root, whose code has no fixed folder).
 * `dotnetTestDirs`: the folders of the .NET test projects (dotnetTestDirs reads them), which count as tests.
 */
export function defaultsFor(
  projects: ProjectSpec[],
  dotnetTestDirs: string[] = [],
  workflows = false,
): { areas: ScanboardConfig['areas']; pathsIgnore: string[]; semgrepConfigs: string[]; coverage: string[] } {
  const forWorkflows = workflows ? [WORKFLOWS_RULESET] : [];
  if (!projects.length)
    return {
      areas: structuredClone(DEFAULTS.areas),
      pathsIgnore: [...DEFAULTS.codeql.pathsIgnore],
      semgrepConfigs: [...DEFAULTS.semgrep.configs, ...forWorkflows],
      coverage: [...DEFAULTS.sonarqube.coverage],
    };
  const areas = { app: [] as string[], scripts: [] as string[], tests: [] as string[] };
  const pathsIgnore: string[] = [];
  const semgrep = [...DEFAULTS.semgrep.configs];
  const coverage: string[] = [];
  for (const p of projects) {
    const dir = projectDir(p);
    const under = (x: string) => (dir === '.' ? x : `${dir}/${x}`);
    coverage.push(...DEFAULTS.sonarqube.coverage.map(under));
    if (p.type === 'node') {
      areas.app.push(...NODE_APP.map(under));
      areas.scripts.push(under('scripts/'));
      areas.tests.push(...DEFAULTS.areas.tests.map(under));
      pathsIgnore.push(...DEFAULTS.codeql.pathsIgnore.map(under));
    } else if (p.type === 'python') {
      areas.app.push(dir === '.' ? './' : `${dir}/`);
      areas.scripts.push(under('scripts/'));
      areas.tests.push(under('tests/'), under('test/'));
      pathsIgnore.push(under('.venv'), under('venv'), under('**/__pycache__'));
      semgrep.push('p/python');
    } else if (p.type === 'php') {
      // Laravel's app/, routes/, config/, Symfony's src/, a WordPress theme or plugin: all of it is the application
      areas.app.push(dir === '.' ? './' : `${dir}/`);
      areas.scripts.push(under('scripts/'));
      areas.tests.push(under('tests/'), under('test/'));
      pathsIgnore.push(under('vendor'));
      semgrep.push('p/php');
    } else if (p.type === 'wordpress') {
      // the site's own code is in wp-content; core (wp-admin, wp-includes) and the uploads aren't the project's
      areas.app.push(under('wp-content/'));
      pathsIgnore.push(...wordpressCore(dir), under('wp-content/uploads'), under('**/node_modules'));
      semgrep.push('p/php');
    } else {
      areas.app.push(dir === '.' ? './' : `${dir}/`);
      areas.tests.push(...dotnetTestDirs.filter((d) => covers(dir, d)).map((d) => (d === '.' ? './' : `${d}/`)));
      pathsIgnore.push(under('**/bin'), under('**/obj'));
      semgrep.push('p/csharp');
    }
  }
  const unique = (xs: string[]) => [...new Set(xs)];
  return {
    areas: { app: unique(areas.app), scripts: unique(areas.scripts), tests: unique(areas.tests) },
    pathsIgnore: unique(pathsIgnore),
    semgrepConfigs: unique([...semgrep, ...forWorkflows]),
    coverage: unique(coverage),
  };
}

/**
 * The repository root: the nearest folder with scanboard.json, from the current directory up; else the git top level; else the nearest folder with package.json, pyproject.toml, composer.json or a solution; else the current
 * directory.
 */
export function findRoot(from = process.cwd()): string {
  const start = resolve(from);
  const upFrom = (has: (dir: string) => boolean): string | undefined => {
    for (let dir = start; ;) {
      if (has(dir)) return dir;
      const up = dirname(dir);
      if (up === dir) return undefined;
      dir = up;
    }
  };
  const withConfig = upFrom((d) => existsSync(join(d, CONFIG_FILE)));
  if (withConfig) return withConfig;
  const top = spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd: start, encoding: 'utf8' });
  if (top.status === 0 && top.stdout.trim()) return resolve(top.stdout.trim());
  const marked = upFrom((d) => {
    if (['package.json', 'pyproject.toml', 'composer.json'].some((f) => existsSync(join(d, f)))) return true;
    try {
      return readdirSync(d).some((n) => SOLUTION.test(n));
    } catch {
      return false;
    }
  });
  return marked ?? start;
}

export interface Project {
  root: string;
  config: ScanboardConfig;
  /** the projects in the repository: from the config, else detected */
  projects: ProjectSpec[];
  /** where `projects` came from */
  projectsFrom: 'config' | 'detected';
  /** the repository has GitHub Actions workflows (hasWorkflows) */
  workflows: boolean;
  /** absolute paths of each scanner's output folder */
  dirs: { data: string; security: string; codeql: string; gitleaks: string; semgrep: string; sonarqube: string };
  /**
   * The data folder's path in the project (forward slashes), which the scans then skip and git must ignore: dataDir,
   * or where --data-dir put it. Undefined when --data-dir put it outside the project: nothing in the project changes.
   */
  dataInProject?: string;
  /** the images, each with its name (image.name, or <folder>:latest): what --build tags. The ones to scan: scannedImages */
  images: (ImageSpec & { name: string })[];
}

/**
 * A gitleaks.allowlists glob as a path regex for gitleaks. `**` spans folders, `*` stays within a name, every other
 * character is literal (`[root-of-the-server]` is a name, not a character class), either slash separates folders. It
 * matches from any folder: `.next/server/x` also matches `apps/web/.next/server/x`, and `app/.next/server/x` in the
 * image (after the `!` gitleaks puts between an archive and a file inside it). A folder covers what's inside it.
 */
export function globToRegex(glob: string): string {
  const SPECIAL: Record<string, string> = {
    '**/': String.raw`(.*[\\/])?`, // any folders, none included
    '**': '.*',
    '*': String.raw`[^\\/]*`,
    '/': String.raw`[\\/]`,
  };
  const body = trimEnd(
    glob.replace(/\\/g, '/').replace(/^(\*\*\/|\/)+/, ''), // matched from any folder already
    '/',
  )
    .split(/(\*\*\/?|\*|\/)/)
    .map((part) => SPECIAL[part] ?? part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('');
  return String.raw`(^|[\\/!])` + body + String.raw`([\\/]|$)`;
}

/** A Docker repository name from a folder name: lowercase, only the characters Docker accepts. */
const imageRepository = (root: string) =>
  basename(root)
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[._-]+/, '') || 'app';

/** The default image: what `docker build -t <folder> .` tags, and what `scanboard --build` builds. */
export const defaultImageName = (root: string) => `${imageRepository(root)}:latest`;

/** The tag `scanboard --build` used before 0.7: still read when it's the only one there. */
export const legacyImageName = (root: string) => `${imageRepository(root)}:local`;

/**
 * The images to scan: each image's name when set. The one image without a name: <folder>:latest, or <folder>:local
 * when only that one exists (an image scanboard built before 0.7); when neither exists, <folder>:latest, for the
 * message saying to build it.
 */
export function scannedImages(project: Project): string[] {
  return project.images.map((image, i) => {
    if (project.config.image[i]?.name) return image.name;
    const exists = (name: string) =>
      spawnSync('docker', ['image', 'inspect', name, '--format', '{{.Id}}'], { stdio: 'ignore' }).status === 0;
    const legacy = legacyImageName(project.root);
    return !exists(image.name) && exists(legacy) ? legacy : image.name;
  });
}

/** An image's name as a file name: `web:1` → `web-1`. */
export const imageSlug = (name: string) => name.replace(/[^\w.-]+/g, '-');

/**
 * The data folder `--data-dir` chose (cli.mts sets it, absolute, for the command and every process it starts): there in
 * place of dataDir, inside the project or outside it. Can also be set by hand, e.g. in CI.
 */
export const DATA_DIR_ENV = 'SCANBOARD_DATA_DIR';

/** A path by its real, long name (no 8.3 short names, no links); as given when it isn't there. */
const realPath = (path: string) => {
  try {
    return realpathSync.native(path);
  } catch {
    return resolve(path);
  }
};

/**
 * `--tmp`'s data folder: <the system's temporary folder>/scanboard/<the project's folder name>-<6 hex> (%TEMP% on
 * Windows, $TMPDIR or /tmp elsewhere), the same at each run of a project, whatever the shell. The 6 hex digits come
 * from the project's full path: two projects with the same folder name (two clones of `web`) get a folder each, rather
 * than mixing their history, baseline and CodeQL databases. On Windows the path counts without its case, as the file
 * system does. The temporary folder by its long name: %TEMP% can be an 8.3 short path (C:\Users\ABCDEF~1\…).
 */
export function tmpDataDir(root: string, platform: NodeJS.Platform = process.platform): string {
  const full = realPath(root);
  const hash = createHash('sha256')
    .update(platform === 'win32' ? full.toLowerCase() : full)
    .digest('hex')
    .slice(0, 6);
  return join(realPath(tmpdir()), 'scanboard', `${basename(full) || 'project'}-${hash}`);
}

/**
 * SEMGREP_APP_TOKEN and where it's set: the environment, else .env.local or .env (Next.js's local files). Only that
 * variable is read, the others stay out of this process. In a file, as dotenv reads it: `export` allowed, a quoted
 * value kept whole (`#` included), a trailing ` # comment` dropped, an empty value as not set. The semgrep check signs
 * in with it, doctor says where it is (never its value).
 */
export const semgrepToken = (root: string) => envSecret(root, 'SEMGREP_APP_TOKEN');

/** A secret the user sets: from the environment, else from the root's .env.local or .env (never scanboard.json). */
export function envSecret(root: string, name: string): { value: string; source: string } | undefined {
  if (process.env[name]) return { value: process.env[name], source: 'the environment' };
  for (const file of ['.env.local', '.env']) {
    let text: string;
    try {
      text = readFileSync(join(root, file), 'utf8');
    } catch {
      continue;
    }
    // [ \t], not \s: an empty value mustn't run on into the next line
    const raw = new RegExp(`^[ \\t]*(?:export[ \\t]+)?${name}[ \\t]*=(.*)$`, 'm').exec(text)?.[1].trim() ?? '';
    const quoted = /^(["'])(.*?)\1(?:\s+#.*)?$/.exec(raw);
    const value = quoted ? quoted[2] : cutComment(raw, true);
    if (value) return { value, source: file };
  }
  return undefined;
}

export function loadProject(root = findRoot()): Project {
  let raw: unknown = {};
  const file = join(root, CONFIG_FILE);
  if (existsSync(file)) {
    try {
      raw = JSON.parse(readFileSync(file, 'utf8'));
    } catch (e) {
      throw new Error(`${CONFIG_FILE} is not valid JSON: ${(e as Error).message}`);
    }
  }
  const config = parseConfig(raw);
  // the files git sees: listed only when needed (detection, or finding the .NET test projects)
  let files: string[] | undefined;
  const allFiles = () => (files ??= repositoryFiles(root));
  const projects = config.projects ?? detectProjects(allFiles());
  // the defaults that depend on the projects, for each of these settings the file doesn't set
  const set = raw as { areas?: Partial<Record<keyof ScanboardConfig['areas'], unknown>>; semgrep?: Json; codeql?: Json; sonarqube?: Json };
  const testDirs = projects.some((p) => p.type === 'dotnet') ? dotnetTestDirs(root, allFiles(), projects) : [];
  const workflows = hasWorkflows(root);
  const computed = defaultsFor(projects, testDirs, workflows);
  for (const k of ['app', 'scripts', 'tests'] as const) if (set.areas?.[k] === undefined) config.areas[k] = computed.areas[k];
  if (set.codeql?.pathsIgnore === undefined) config.codeql.pathsIgnore = computed.pathsIgnore;
  if (set.semgrep?.configs === undefined) config.semgrep.configs = computed.semgrepConfigs;
  if (set.sonarqube?.coverage === undefined) config.sonarqube.coverage = computed.coverage;
  const fromFlag = process.env[DATA_DIR_ENV];
  const data = fromFlag ? resolve(fromFlag) : join(root, config.dataDir);
  const inProject = relative(root, data);
  if (!inProject) throw new Error(`--data-dir can't be the project's folder itself: choose a folder for scanboard's output alone`);
  return {
    root,
    config,
    projects,
    projectsFrom: config.projects ? 'config' : 'detected',
    workflows,
    dirs: {
      data,
      security: join(data, 'security'),
      codeql: join(data, 'codeql'),
      gitleaks: join(data, 'gitleaks'),
      semgrep: join(data, 'semgrep'),
      sonarqube: join(data, 'sonarqube'),
    },
    dataInProject: inProject.startsWith('..') || isAbsolute(inProject) ? undefined : inProject.replace(/\\/g, '/'),
    images: config.image.map((image) => ({ ...image, name: image.name ?? defaultImageName(root) })),
  };
}

/** loadProject, or exit 2 with the problem: a broken config must stop everything before any scan. */
export function loadProjectOrExit(): Project {
  try {
    return loadProject();
  } catch (e) {
    console.error((e as Error).message);
    process.exit(2);
  }
}

export const SCANNERS = ['gitleaks', 'semgrep', 'codeql', 'sonarqube'] as const;

/**
 * The node arguments that start one of this package's scanners: the compiled .mjs when installed, the .mts source
 * through tsx while developing scanboard itself.
 */
export function scannerArgs(name: string): string[] {
  const fromSource = import.meta.url.endsWith('.mts');
  const file = join(import.meta.dirname, `${name}.${fromSource ? 'mts' : 'mjs'}`);
  return fromSource ? ['--import', 'tsx', file] : [file];
}

/** The env files gitleaks reads own secrets from: the configured list, else every .env* in the root but examples. */
export function envFilesOf(names: string[], configured?: string[]): string[] {
  if (configured) return configured;
  return names.filter((n) => /^\.env(\.[\w.-]+)?$/.test(n) && !/\.(example|sample|template|dist|defaults)$/.test(n)).sort(byCodeUnit);
}
