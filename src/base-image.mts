/**
 * The image's base image (roadmap milestone 23): which of the image check's findings a rebuild on today's release of
 * the final stage's `FROM` would clear, which that release still carries, and which the Dockerfile's own steps added.
 *
 * Not from `docker scout recommendations` or `quickview`: text only, Scout only, and without provenance attestations
 * they guess the base wrong (on an image built on alpine 3.24.4 they took today's node:26-alpine for its base and
 * called it up to date). Instead, today's base is pulled and scanned by the same pinned Trivy (run.mts), and each
 * finding is compared with it:
 *
 * - **rebuild**: today's base has the package, and Trivy no longer reports the advisory in it (found by Docker Scout
 *   only, so Trivy can't tell: at the fixed version or later, an OS package's only on the same distribution release);
 * - **base**: today's base has it, still affected;
 * - **ours**: today's base doesn't have it: a step of the Dockerfile installed it.
 *
 * Language packages are sorted by where they are: a copy (`package.paths`) is the base's when today's base has a
 * package of the same name there (a Python distribution: in the same site-packages, copyKey), or when it's inside a
 * package tree today's base ships (`usr/local/lib/node_modules/npm/…`) even with no copy there any more: a rebuild
 * removes it. Every copy the base's: cleared when each still there is at the fixed version or later; none, the app's
 * own; some of each, not sorted (a rebuild leaves the app's copy). While a rebuild clears at least one finding, one `note` finding per image says so, at the
 * `FROM` line: never counted twice (one finding, not the CVEs again; the VDR skips it, it has no package), and its ID
 * keyed on the image, the Dockerfile and the `FROM` reference without a digest, so it stays while the line does.
 * Pure: tested in test/base-image.test.ts.
 */
import { dockerFroms } from './eol.mjs';
import { idOf, type SecurityFinding } from './findings.mjs';
import { compareVersions } from './osv.mjs';
import { trivySourcePackage, trivyVulnerabilities, type TrivyReport } from './trivy.mjs';

/** The final stage's base image, as its `FROM` names it. */
export interface BaseRef {
  /** as written, its ARG defaults filled in: node:26-alpine, node:26-alpine@sha256:… */
  image: string;
  /** what to pull to get today's release: the reference without its digest */
  pull: string;
  /** the `FROM` line that names it (a stage's, when the final stage starts from another stage) */
  line: number;
  /** pinned by digest: a rebuild gets the same base, the digest is what moves */
  pinned: boolean;
}

/**
 * The image the final stage is built on: its `FROM`, followed through the stages it names (`FROM build`), to an image
 * of a registry. A string: why there's none to compare with.
 */
export function finalBase(dockerfile: string): BaseRef | string {
  const froms = dockerFroms(dockerfile);
  if (!froms.length) return 'no FROM';
  let at = froms.length - 1;
  for (let hops = 0; hops < froms.length; hops++) {
    const name = froms[at].image.toLowerCase();
    const stage = froms.findLastIndex((f, i) => i < at && f.stage === name);
    if (stage < 0) break;
    at = stage;
  }
  const { image, line } = froms[at];
  if (!image || image.includes('$')) return `its FROM (line ${line}) names a build argument with no default`;
  if (image.toLowerCase() === 'scratch') return 'built FROM scratch: no base image';
  const digest = /^(.+?)@sha256:[0-9a-f]{64}$/i.exec(image);
  const pull = digest ? digest[1] : image;
  const slash = pull.lastIndexOf('/');
  if (digest && pull.lastIndexOf(':') <= slash) return `its FROM (line ${line}) is pinned by digest alone: no tag to compare with`;
  return { image, pull, line, pinned: !!digest };
}

/** The base's OS packages, by name (each source package and each binary one), with their versions. */
export function basePackages(report: TrivyReport): Map<string, string> {
  const versions = new Map<string, string>();
  for (const result of report.Results ?? []) {
    if (result.Class !== 'os-pkgs') continue;
    for (const p of result.Packages ?? []) {
      const release = (p as { Release?: string }).Release;
      if (p.Version) versions.set(p.Name, release ? `${p.Version}-${release}` : p.Version);
    }
    // the findings name OS packages by their source package (openssl for libssl3), as Scout does: those win
    for (const p of result.Packages ?? [])
      if (p.SrcName && p.SrcVersion) versions.set(p.SrcName, p.SrcRelease ? `${p.SrcVersion}-${p.SrcRelease}` : p.SrcVersion);
  }
  return versions;
}

/**
 * Where a copy of a language package is, the same whatever its version: its file (no leading /), except a Python
 * distribution's, whose folder names its version (`site-packages/pip-24.0.dist-info/METADATA`): that one by its
 * site-packages folder and its normalised name (`site-packages/pip`).
 */
export function copyKey(path: string): string {
  const plain = path.replace(/^\/+/, '');
  const python = /^(.*\/site-packages\/)([^/]+?)-[^/-]+\.(?:dist|egg)-info\/[^/]+$/.exec(plain);
  return python ? `${python[1]}${python[2].toLowerCase().replace(/[-_.]+/g, '-')}` : plain;
}

/** The package tree a node package's file is in: up to its first package (`usr/local/lib/node_modules/npm/`). */
const treeOf = (key: string) => /^(.*?node_modules\/(?:@[^/]+\/)?[^/]+\/)/.exec(key)?.[1];

/** The base's language packages, by copy (copyKey): their name and version. */
export function baseFiles(report: TrivyReport): Map<string, { name: string; version: string }> {
  const files = new Map<string, { name: string; version: string }>();
  for (const result of report.Results ?? []) {
    if (result.Class !== 'lang-pkgs') continue;
    for (const p of result.Packages ?? [])
      if (p.FilePath && p.Version) files.set(copyKey(p.FilePath), { name: p.Name, version: p.Version });
  }
  return files;
}

/**
 * What Trivy still reports in today's base: each advisory with its OS package (by source package, as the findings name
 * it) or its language package's copy (copyKey). What a rebuild would leave.
 */
export function baseVulnerabilities(report: TrivyReport): Set<string> {
  const keys = new Set<string>();
  for (const { v, result } of trivyVulnerabilities(report)) {
    if (result.Class === 'os-pkgs') keys.add(`${v.VulnerabilityID}\0${trivySourcePackage(v, result)?.name ?? v.PkgName}`);
    else if (v.PkgPath) keys.add(`${v.VulnerabilityID}\0${copyKey(v.PkgPath)}`);
  }
  return keys;
}

/** The distribution release an OS names, for comparing two: alpine 3.24 (3.24.4), ubuntu 24.04, debian 12 (12.11). */
export function releaseOf(os: string | undefined): string | undefined {
  const m = /^(\S+) (\d+)(?:\.(\d+))?/.exec(os ?? '');
  if (!m) return undefined;
  return ['alpine', 'ubuntu'].includes(m[1]) && m[3] !== undefined ? `${m[1]} ${m[2]}.${m[3]}` : `${m[1]} ${m[2]}`;
}

/** dpkg's ordering of a version's parts: `~` before anything (even the end), letters before other characters. */
function order(c: string | undefined): number {
  if (c === undefined || /\d/.test(c)) return 0;
  if (c === '~') return -1;
  if (/[A-Za-z]/.test(c)) return c.charCodeAt(0);
  return c.charCodeAt(0) + 256;
}

function compareParts(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    // the non-digits, character by character
    while ((i < a.length && !/\d/.test(a[i])) || (j < b.length && !/\d/.test(b[j]))) {
      const d = order(a[i]) - order(b[j]);
      if (d) return Math.sign(d);
      i++;
      j++;
    }
    // then the digits, as numbers
    const x = /^\d*/.exec(a.slice(i))![0];
    const y = /^\d*/.exec(b.slice(j))![0];
    const d = Number(x || 0) - Number(y || 0);
    if (d) return Math.sign(d);
    i += x.length;
    j += y.length;
  }
  return 0;
}

/**
 * Two OS package versions compared as dpkg does (Alpine's `1.37.0-r35` and RPM's `3.0.7-27.el9` order the same way for
 * what matters here: the release, then the revision): negative when `a` is older. Epochs are left out: a base's tag
 * doesn't change one.
 */
export function compareOsVersions(a: string, b: string): number {
  const split = (v: string) => {
    const plain = v.replace(/^\d+:/, '');
    const dash = plain.lastIndexOf('-');
    return dash < 0 ? [plain, ''] : [plain.slice(0, dash), plain.slice(dash + 1)];
  };
  const [ua, ra] = split(a);
  const [ub, rb] = split(b);
  return compareParts(ua, ub) || compareParts(ra, rb);
}

export type BaseGroup = 'rebuild' | 'base' | 'ours';
const OS_ECOSYSTEMS = new Set(['apk', 'deb', 'rpm']);

/** Today's release of a base image, as Trivy listed it. */
export interface BaseToday {
  /** its OS packages (basePackages) */
  packages: Map<string, string>;
  /** its language packages, by copy (baseFiles) */
  files?: Map<string, { name: string; version: string }>;
  /** what Trivy still reports in it (baseVulnerabilities): `<advisory>\0<OS package>`, `<advisory>\0<copy>` */
  vulnerable?: Set<string>;
  /** on the image's distribution release (alpine 3.24 both): an OS package's fixed version applies to it */
  sameRelease?: boolean;
}

/**
 * Where an image finding comes from, against today's base, with the version today's base has; undefined when it
 * can't be told. `known`: Trivy reported it in the image, so its report on today's base decides whether the advisory
 * is still there (whatever the branch: a fixed version of alpine 3.20's says nothing of 3.25's). Found by Docker Scout
 * only: by version, an OS package's only on the same distribution release. A language package without paths, or with
 * copies both in the base and outside it: not told.
 */
export function groupOf(f: SecurityFinding, base: BaseToday, known = false): { group: BaseGroup; today?: string } | undefined {
  if (!f.package) return undefined;
  const { name, ecosystem, fixedIn, paths } = f.package;
  const still = (where: string) => base.vulnerable?.has(`${f.rule}\0${where}`) ?? false;
  if (OS_ECOSYSTEMS.has(ecosystem)) {
    const today = base.packages.get(name);
    if (today === undefined) return { group: 'ours' };
    if (known) return { group: still(name) ? 'base' : 'rebuild', today };
    if (!base.sameRelease) return undefined;
    return { group: fixedIn && compareOsVersions(today, fixedIn) >= 0 ? 'rebuild' : 'base', today };
  }
  if (!paths?.length) return undefined;
  const files = base.files ?? new Map<string, { name: string; version: string }>();
  // the package trees today's base ships: a copy in one of them is the base's, there today or not
  const trees = new Set([...files.keys()].map(treeOf).filter(Boolean));
  const copies = paths.map(copyKey).map((key) => {
    const there = files.get(key);
    if (there?.name === name) return { key, version: there.version };
    const tree = treeOf(key);
    return tree && trees.has(tree) ? { key, version: undefined } : undefined; // gone from today's base: a rebuild removes it
  });
  if (copies.every((c) => !c)) return { group: 'ours' };
  if (copies.some((c) => !c)) return undefined; // the base's and the app's: a rebuild leaves the app's
  const present = copies.filter((c) => c!.version !== undefined) as { key: string; version: string }[];
  // the oldest copy still there: what the fix names
  const today = present.map((c) => c.version).sort(compareVersions)[0];
  if (today === undefined) return { group: 'rebuild' };
  // a rebuild clears the finding only if it clears every copy
  if (known) return { group: present.some((c) => still(c.key)) ? 'base' : 'rebuild', today };
  return { group: fixedIn && compareVersions(today, fixedIn) >= 0 ? 'rebuild' : 'base', today };
}

/** One image compared with today's release of its base. */
export interface BaseComparison extends BaseToday {
  /** the image's name, as the findings' locations start with it */
  image: string;
  /** repository-relative */
  dockerfile: string;
  base: BaseRef;
  /** today's base's OS, in words: alpine 3.25.1 */
  os?: string;
}

/** The images a finding's location names: `web:1, worker:1: apk/busybox@1.37.0-r35` */
const imagesOf = (f: SecurityFinding): string[] => {
  const colon = f.location.indexOf(': ');
  return colon < 0 ? [] : f.location.slice(0, colon).split(', ');
};

/** The first of a language package's files in today's base, for the fix: where to look. */
const where = (f: SecurityFinding) => {
  const [first, ...rest] = f.package?.paths ?? [];
  return first ? ` (${first}${rest.length ? ` and ${rest.length} more` : ''})` : '';
};

/** What today's base has of a package that a rebuild clears: a version, or none any more where the image has it. */
const has = (name: string, today: string | undefined) => (today ? `has ${name} ${today}` : `no longer ships that copy of ${name}`);

const UPGRADE: Record<string, (name: string) => string> = {
  apk: (n) => `apk upgrade --no-cache ${n}`,
  deb: (n) => `apt-get install --only-upgrade ${n}`,
  rpm: (n) => `dnf upgrade ${n}`,
};

/** The note's rule: a rebuild on today's base image clears some of the image's findings. */
export const BASE_REFRESH_RULE = 'image/base-refresh';

/** The IDs a rebuild note clears, from its details (`… · clears image-1a2b3c4d, image-…`); none for another finding. */
export function clearedBy(f: Pick<SecurityFinding, 'rule' | 'details'>): string[] {
  if (f.rule !== BASE_REFRESH_RULE) return [];
  const part = f.details?.split(' · ').find((p) => p.startsWith('clears '));
  return part ? part.slice('clears '.length).split(', ') : [];
}

export const noteIdOf = (c: Pick<BaseComparison, 'image' | 'dockerfile' | 'base'>) =>
  idOf('image', `${c.image}\0${c.dockerfile}\0${c.base.pull}\0refresh`);

/**
 * The image findings with what their base says about them: each OS package finding's \`fix\` for its group (the same
 * group in every image that ships it; mixed, the fix stays), and, per image, the note while a rebuild clears any.
 */
export function compareWithBase(
  findings: SecurityFinding[],
  comparisons: BaseComparison[],
  known: Set<string> = new Set(),
): SecurityFinding[] {
  if (!comparisons.length) return findings;
  const groups = new Map<SecurityFinding, { c: BaseComparison; group: BaseGroup; today?: string }[]>();
  for (const f of findings) {
    const images = imagesOf(f);
    const found = comparisons
      .filter((c) => images.includes(c.image))
      .flatMap((c) => {
        const g = groupOf(f, c, known.has(f.id));
        return g ? [{ c, ...g }] : [];
      });
    if (found.length) groups.set(f, found);
  }
  const updated = findings.map((f) => {
    const found = groups.get(f);
    if (!found || !f.package || new Set(found.map((x) => x.group)).size > 1) return f;
    const [{ c, group, today }] = found;
    const { name, ecosystem, fixedIn } = f.package;
    const os = OS_ECOSYSTEMS.has(ecosystem);
    const pull = c.base.pull;
    if (group === 'rebuild')
      return {
        ...f,
        fix: c.base.pinned
          ? `Cleared by moving ${c.dockerfile}'s pinned digest of ${pull} to its current one, which ${has(name, today)} (${noteIdOf(c)}), then rebuilding and re-scanning.`
          : `Cleared by rebuilding on today's ${pull}, which ${has(name, today)} (${noteIdOf(c)}): scanboard --build, then re-scan. No change to the Dockerfile.`,
      };
    if (!fixedIn) return f; // the distribution won't fix it, or hasn't yet: the scanner's own advice stays
    if (group === 'base')
      return {
        ...f,
        fix: os
          ? `Today's ${pull} still has ${name} ${today}, still affected (fixed in ${fixedIn}): upgrade it in ${c.dockerfile} (${UPGRADE[ecosystem](name)}), or move to a tag that has the fix, then re-scan.`
          : `Today's ${pull} still ships ${name} ${today}${where(f)}, still affected (fixed in ${fixedIn}): leave what ships it out of the final stage when the app doesn't need it (the npm a Node.js image carries, run only at build time), or move to a tag that has the fix, then re-scan.`,
      };
    if (!os) return f; // the app's own dependency: the scanner's advice (upgrade it via what ships it) is the one
    return {
      ...f,
      fix: `Not from ${pull}: a step of ${c.dockerfile} installs it. Fixed in ${name} ${fixedIn}: rebuild (scanboard --build) so that step installs the fixed version, or pin it there, then re-scan.`,
    };
  });
  const notes = comparisons.flatMap((c): SecurityFinding[] => {
    const own = findings.filter((f) => imagesOf(f).includes(c.image));
    const cleared = own.filter((f) => groups.get(f)?.find((x) => x.c === c)?.group === 'rebuild');
    if (!cleared.length) return [];
    const { pull, line, pinned } = c.base;
    const count = `${cleared.length} of ${own.length} vulnerabilit${own.length === 1 ? 'y' : 'ies'} in ${c.image}`;
    return [
      {
        id: noteIdOf(c),
        check: 'image',
        severity: 'note',
        area: 'image',
        rule: BASE_REFRESH_RULE,
        title: pinned
          ? `${pull} has moved on from the pinned digest: moving it clears ${count}`
          : `${pull} has moved on: rebuilding clears ${count}`,
        location: `${c.dockerfile}:${line}`,
        file: c.dockerfile,
        line,
        fix: pinned
          ? `Move the digest pinned in ${c.dockerfile}:${line} to ${pull}'s current one (Dependabot's docker ecosystem keeps it moving), rebuild (scanboard --build), then re-scan.`
          : `Rebuild on today's ${pull} (scanboard --build, which pulls it), then re-scan: no change to the Dockerfile.`,
        fixable: true,
        details: [`today's ${pull}${c.os ? `: ${c.os}` : ''}`, `clears ${cleared.map((f) => f.id).join(', ')}`].join(' · '),
      },
    ];
  });
  return [...updated, ...notes];
}
