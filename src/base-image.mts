/**
 * The image's base image (roadmap milestone 23): which of the image check's findings a rebuild on today's release of
 * the final stage's `FROM` would clear, which that release still carries, and which the Dockerfile's own steps added.
 *
 * Not from `docker scout recommendations` or `quickview`: text only, Scout only, and without provenance attestations
 * they guess the base wrong (on an image built on alpine 3.24.4 they took today's node:26-alpine for its base and
 * called it up to date). Instead, today's base is pulled and listed by the same pinned Trivy (run.mts), and each OS
 * package finding is compared with it by version:
 *
 * - **rebuild**: today's base has the package at the fixed version or later;
 * - **base**: today's base has it, at a version short of the fix;
 * - **ours**: today's base doesn't have it: a step of the Dockerfile installed it.
 *
 * Language packages (the npm a Node.js image ships, the app's own) aren't sorted: a name alone can't tell the base's
 * copy from the app's. While a rebuild clears at least one finding, one `note` finding per image says so, at the
 * `FROM` line: never counted twice (one finding, not the CVEs again; the VDR skips it, it has no package), and its ID
 * keyed on the image, the Dockerfile and the `FROM` reference without a digest, so it stays while the line does.
 * Pure: tested in test/base-image.test.ts.
 */
import { dockerFroms } from './eol.mjs';
import { idOf, type SecurityFinding } from './findings.mjs';
import type { TrivyReport } from './trivy.mjs';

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

/** Where an image finding comes from, against today's base; undefined for a language package (not sorted). */
export function groupOf(f: SecurityFinding, base: Map<string, string>): BaseGroup | undefined {
  if (!f.package || !OS_ECOSYSTEMS.has(f.package.ecosystem)) return undefined;
  const today = base.get(f.package.name);
  if (today === undefined) return 'ours';
  return f.package.fixedIn && compareOsVersions(today, f.package.fixedIn) >= 0 ? 'rebuild' : 'base';
}

/** One image compared with today's release of its base. */
export interface BaseComparison {
  /** the image's name, as the findings' locations start with it */
  image: string;
  /** repository-relative */
  dockerfile: string;
  base: BaseRef;
  /** today's base's OS packages (basePackages) */
  packages: Map<string, string>;
  /** today's base's OS, in words: alpine 3.25.1 */
  os?: string;
}

/** The images a finding's location names: `web:1, worker:1: apk/busybox@1.37.0-r35` */
const imagesOf = (f: SecurityFinding): string[] => {
  const colon = f.location.indexOf(': ');
  return colon < 0 ? [] : f.location.slice(0, colon).split(', ');
};

const UPGRADE: Record<string, (name: string) => string> = {
  apk: (n) => `apk upgrade --no-cache ${n}`,
  deb: (n) => `apt-get install --only-upgrade ${n}`,
  rpm: (n) => `dnf upgrade ${n}`,
};

export const noteIdOf = (c: Pick<BaseComparison, 'image' | 'dockerfile' | 'base'>) =>
  idOf('image', `${c.image}\0${c.dockerfile}\0${c.base.pull}\0refresh`);

/**
 * The image findings with what their base says about them: each OS package finding's \`fix\` for its group (the same
 * group in every image that ships it; mixed, the fix stays), and, per image, the note while a rebuild clears any.
 */
export function compareWithBase(findings: SecurityFinding[], comparisons: BaseComparison[]): SecurityFinding[] {
  if (!comparisons.length) return findings;
  const groups = new Map<SecurityFinding, { c: BaseComparison; group: BaseGroup }[]>();
  for (const f of findings) {
    const images = imagesOf(f);
    const found = comparisons
      .filter((c) => images.includes(c.image))
      .map((c) => ({ c, group: groupOf(f, c.packages) }))
      .filter((x): x is { c: BaseComparison; group: BaseGroup } => !!x.group);
    if (found.length) groups.set(f, found);
  }
  const updated = findings.map((f) => {
    const found = groups.get(f);
    if (!found || !f.package || new Set(found.map((x) => x.group)).size > 1) return f;
    const [{ c, group }] = found;
    const { name, ecosystem, fixedIn } = f.package;
    const today = c.packages.get(name);
    const pull = c.base.pull;
    if (group === 'rebuild')
      return {
        ...f,
        fix: c.base.pinned
          ? `Cleared by moving ${c.dockerfile}'s pinned digest of ${pull} to its current one, which has ${name} ${today} (${noteIdOf(c)}), then rebuilding and re-scanning.`
          : `Cleared by rebuilding on today's ${pull}, which has ${name} ${today} (${noteIdOf(c)}): scanboard --build, then re-scan. No change to the Dockerfile.`,
      };
    if (!fixedIn) return f; // the distribution won't fix it, or hasn't yet: the scanner's own advice stays
    if (group === 'base')
      return {
        ...f,
        fix: `Today's ${pull} still has ${name} ${today}, short of ${fixedIn}: upgrade it in ${c.dockerfile} (${UPGRADE[ecosystem](name)}), or move to a tag that has the fix, then re-scan.`,
      };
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
        rule: 'image/base-refresh',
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
