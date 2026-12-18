/**
 * `scanboard sbom`: one CycloneDX 1.6 SBOM per project, its production dependencies, from the lockfile.
 *
 * Node (any of the four lockfiles), Python and PHP: syft (https://github.com/anchore/syft, Apache-2.0) from its
 * image, pinned by digest, with only the lockfile cataloger of the project's type, and no network at all
 * (`--network none`): the SBOM is what the lockfile says, nothing looked up. syft leaves out Composer's dev packages,
 * and npm's (package-lock.json marks them); from the other lockfiles it keeps what dev dependencies pull in, and
 * Python's dev groups: those come out here, by the production packages node-lock.mts reads from the node lockfiles,
 * and for Python uv's production export, Pipfile.lock's default section or the requirements files that aren't dev
 * ones. .NET: syft reads only packages.lock.json, which few
 * projects have: built here from `dotnet list package --include-transitive` (after the restore the audit runs too),
 * test projects left out.
 *
 * Then each SBOM names the project as its subject (syft's is the folder it scanned), drops syft's own records (the
 * lockfile as a "file" component, a Python project listed as its own dependency), and starts the dependency graph at
 * the project's direct dependencies. Pure functions, tested in test/sbom.test.ts on syft's output for the samples.
 */
import { randomUUID } from 'node:crypto';
import type { DotnetListReport } from './dotnet.mjs';
import { normalizeName } from './python.mjs';
import type { WpSite } from './wordpress.mjs';

export const SYFT_VERSION = '1.57.2';
/** pinned by digest, the same on Docker Hub and ghcr.io/anchore/syft: `pnpm pins` moves it, as TRIVY_IMAGE (trivy.mts) */
export const SYFT_IMAGE = `anchore/syft:v${SYFT_VERSION}@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a`;
export const SPEC_VERSION = '1.6';
/** the one syft cataloger for each project type: the lockfile's (not node_modules, site-packages or vendor/) */
export const SYFT_CATALOGERS = {
  node: 'javascript-lock-cataloger',
  python: 'python-package-cataloger',
  php: 'php-composer-lock-cataloger',
} as const;

export interface CdxComponent {
  'bom-ref'?: string;
  type: string;
  name: string;
  group?: string;
  version?: string;
  purl?: string;
  properties?: { name: string; value: string }[];
  [key: string]: unknown;
}
export interface CdxBom {
  bomFormat: 'CycloneDX';
  specVersion: string;
  serialNumber?: string;
  version: number;
  metadata?: {
    timestamp?: string;
    tools?: { components?: CdxComponent[] };
    component?: CdxComponent;
    [key: string]: unknown;
  };
  components?: CdxComponent[];
  dependencies?: { ref: string; dependsOn?: string[] }[];
}

/** The SBOM, or why it isn't one. */
export function checkBom(bom: unknown): CdxBom | string {
  if (typeof bom !== 'object' || bom === null || Array.isArray(bom)) return 'not a JSON object';
  const b = bom as Partial<CdxBom>;
  if (b.bomFormat !== 'CycloneDX') return `bomFormat ${String(b.bomFormat)}, expected CycloneDX`;
  if (b.components !== undefined && !Array.isArray(b.components)) return '"components" is not a list';
  return bom as CdxBom;
}

/** The project an SBOM describes: its name and version from its manifest, else its folder's name. */
export interface SbomSubject {
  type: 'node' | 'python' | 'php' | 'dotnet' | 'wordpress';
  name: string;
  version?: string;
  /** its direct production dependencies, by name */
  direct: string[];
}

/** package.json, composer.json or pyproject.toml → the subject; `fallback` (the folder's name) when it has no name. */
export function subjectOf(type: SbomSubject['type'], manifest: string | undefined, fallback: string): SbomSubject {
  let name: string | undefined;
  let version: string | undefined;
  let direct: string[] = [];
  if (type === 'node' || type === 'php') {
    try {
      const m = JSON.parse(manifest ?? '{}') as Record<string, unknown>;
      name = typeof m.name === 'string' ? m.name : undefined;
      version = typeof m.version === 'string' ? m.version : undefined;
      const deps = (key: string) => Object.keys((m[key] as Record<string, string> | undefined) ?? {});
      direct =
        type === 'node' ? [...deps('dependencies'), ...deps('optionalDependencies')] : deps('require').filter((d) => d.includes('/')); // not php, ext-*, lib-*
    } catch {
      // unreadable: the folder's name, no direct dependencies
    }
  } else if (type === 'python' && manifest) {
    // the [project] table: the lines after its header, up to the next table
    const lines = manifest.split(/\r?\n/);
    const start = lines.findIndex((l) => l.trimEnd() === '[project]');
    const end = lines.findIndex((l, i) => i > start && l.startsWith('['));
    const project = start < 0 ? '' : lines.slice(start + 1, end < 0 ? undefined : end).join('\n');
    name = /^name\s*=\s*["']([^"']+)["']/m.exec(project)?.[1];
    version = /^version\s*=\s*["']([^"']+)["']/m.exec(project)?.[1];
    const list = /^dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(project)?.[1] ?? '';
    direct = [...list.matchAll(/["']\s*([A-Za-z0-9][\w.-]*)/g)].map((m) => m[1]);
  }
  return { type, name: name ?? fallback, version, direct };
}

const PURL_TYPE = { node: 'npm', python: 'pypi', php: 'composer', dotnet: 'nuget' } as const;

/** pkg:npm/%40scope/name@1.0.0, pkg:composer/vendor/name, pkg:pypi/name@1.0 */
export function purlOf(type: keyof typeof PURL_TYPE, name: string, version?: string): string {
  const path =
    type === 'node' && name.startsWith('@')
      ? `%40${name.slice(1)}`
      : type === 'python'
        ? normalizeName(name)
        : name.split('/').map(encodeURIComponent).join('/');
  return `pkg:${PURL_TYPE[type]}/${path}${version ? `@${encodeURIComponent(version)}` : ''}`;
}

/** The paths syft found a component in (its `syft:location:N:path` properties), relative to the project. */
export const locationsOf = (c: CdxComponent) =>
  (c.properties ?? []).filter((p) => /^syft:location:\d+:path$/.test(p.name)).map((p) => p.value.replace(/^\//, ''));

const ROOT_REF = 'project';

/**
 * syft's SBOM as the project's: the project as its subject, syft's file records and the project itself out of the
 * components, `keep` applied (Python's production filter), the graph pruned to what's left and started at the
 * direct dependencies; scanboard added to the tools, a new serial number.
 */
export function finishBom(
  bom: CdxBom,
  subject: SbomSubject,
  opts: { keep?: (c: CdxComponent) => boolean; scanboardVersion: string; now: Date; selfListed?: boolean },
): CdxBom {
  const norm = (name: string) => (subject.type === 'python' ? normalizeName(name) : name);
  const key = (c: CdxComponent) => norm(c.group ? `${c.group}/${c.name}` : c.name);
  // the project itself: npm's lockfile and yarn 4's list it (as 0.0.0-use.local), uv.lock too; `selfListed: false`
  // for a list that can't have it (a WordPress site in a folder named wordpress isn't its core)
  const self = opts.selfListed === false ? undefined : norm(subject.name);
  const components = (bom.components ?? []).filter((c) => c.type !== 'file' && key(c) !== self && (opts.keep?.(c) ?? true));
  const kept = new Set(components.map((c) => c['bom-ref']).filter(Boolean));
  const direct = new Set(subject.direct.map(norm));
  const rootDeps = components.filter((c) => direct.has(key(c))).map((c) => c['bom-ref']!);
  const dependencies = [
    { ref: ROOT_REF, dependsOn: [...new Set(rootDeps)] },
    ...(bom.dependencies ?? [])
      .filter((d) => kept.has(d.ref))
      .map((d) => ({ ref: d.ref, dependsOn: (d.dependsOn ?? []).filter((r) => kept.has(r)) })),
  ];
  return {
    bomFormat: 'CycloneDX',
    specVersion: bom.specVersion,
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      ...bom.metadata,
      timestamp: opts.now.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      tools: {
        components: [
          ...(bom.metadata?.tools?.components ?? []),
          { type: 'application', name: 'scanboard', group: '@websolutespa', version: opts.scanboardVersion },
        ],
      },
      component: projectComponent(subject),
    },
    components,
    dependencies,
  };
}

function projectComponent(s: SbomSubject): CdxComponent {
  return {
    'bom-ref': ROOT_REF,
    type: 'application',
    name: s.name,
    ...(s.version ? { version: s.version } : {}),
    // a WordPress site has no package of its own, so no purl
    ...(s.type !== 'wordpress' ? { purl: purlOf(s.type, s.name, s.version) } : {}),
  };
}

/**
 * A WordPress site's SBOM (wordpress.mts): core, with WordPress's CPE (no purl type exists for WordPress: a generic
 * one), and each plugin, must-use plugin and theme by its slug, its kind and file as properties, at its header's
 * version. All of them the site's direct dependencies: WordPress loads them itself.
 */
export function wordpressBom(site: WpSite, subject: SbomSubject, opts: { scanboardVersion: string; now: Date }): CdxBom {
  const components: CdxComponent[] = [];
  if (site.core)
    components.push({
      'bom-ref': 'wordpress',
      type: 'framework',
      name: 'wordpress',
      version: site.core.version,
      cpe: `cpe:2.3:a:wordpress:wordpress:${site.core.version}:*:*:*:*:*:*:*`,
      purl: `pkg:generic/wordpress@${encodeURIComponent(site.core.version)}`,
    });
  for (const e of site.extensions)
    components.push({
      'bom-ref': `wordpress-${e.kind}:${e.slug}`,
      type: 'library',
      name: e.slug,
      ...(e.version ? { version: e.version } : {}),
      ...(e.name !== e.slug ? { description: e.name } : {}),
      properties: [
        { name: 'scanboard:wordpress:kind', value: e.kind },
        { name: 'scanboard:wordpress:file', value: e.file },
      ],
    });
  return finishBom(
    { bomFormat: 'CycloneDX', specVersion: SPEC_VERSION, version: 1, components },
    { ...subject, direct: components.map((c) => c.name) },
    { ...opts, selfListed: false },
  );
}

/**
 * A .NET project's SBOM from `dotnet list package --include-transitive --format json`: every package the restore
 * resolved, in any target framework, once per version; the projects `isTest` says are tests left out. The graph only
 * from the project to its direct packages: the list doesn't say which package pulls which.
 */
export function dotnetBom(
  report: DotnetListReport,
  isTest: (projectFile: string) => boolean,
  subject: SbomSubject,
  opts: { scanboardVersion: string; now: Date },
): CdxBom {
  const components = new Map<string, CdxComponent>();
  const direct = new Set<string>();
  for (const project of report.projects.filter((p) => !isTest(p.path)))
    for (const fw of project.frameworks ?? [])
      for (const [list, top] of [
        [fw.topLevelPackages ?? [], true],
        [fw.transitivePackages ?? [], false],
      ] as const)
        for (const pkg of list) {
          if (!pkg.resolvedVersion) continue;
          const purl = purlOf('dotnet', pkg.id, pkg.resolvedVersion);
          components.set(purl, { 'bom-ref': purl, type: 'library', name: pkg.id, version: pkg.resolvedVersion, purl });
          if (top) direct.add(purl);
        }
  const list = [...components.values()].sort((a, b) => a.purl!.localeCompare(b.purl!));
  return finishBom(
    { bomFormat: 'CycloneDX', specVersion: SPEC_VERSION, version: 1, components: list },
    { ...subject, direct: list.filter((c) => direct.has(c.purl!)).map((c) => c.name) },
    opts,
  );
}
