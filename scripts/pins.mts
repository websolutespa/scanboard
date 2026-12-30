/**
 * `pnpm pins [--write] [--min-age <days>] [--no-verify]`: the scanners scanboard pins in its sources, checked against
 * their releases, and moved when a newer one is ready. Dependabot can't do it: the pins are constants in TypeScript.
 * Also the Node.js of the Dockerfile's stages and .nvmrc, one version in all three (the newest of its major, once
 * Docker Hub has its -alpine image).
 *
 *   pnpm pins                # what would change, and why (exit 0 nothing to do, 1 updates ready, 2 a problem)
 *   pnpm pins --write        # move each ready pin, then prettier and pnpm verify (nothing is committed)
 *
 * A release is ready when it's the highest stable one out for at least `--min-age` days (14, as Dependabot's cooldown
 * in .github/dependabot.yml: a compromised release is usually withdrawn by then), its image is on Docker Hub, and the
 * second registry the project publishes to (ghcr.io for Trivy and syft; Amazon's public copy of Docker's official
 * images for SonarQube and Node.js) serves the same digest. The digest is the multi-platform index's, read with the registries'
 * HTTP API (a HEAD request, no image pulled, no Docker needed).
 *
 * It also checks what's pinned now. The tag of the pinned version pointing to another digest is an alarm, and nothing
 * moves for that scanner: Trivy's Docker Hub tags were re-pushed by an attacker in March 2026 (GHSA-69fq-xp46-6x23).
 * The exception is Docker's official images (SonarQube's, Node.js'), which Docker rebuilds under the same tag when their base
 * image changes: a rebuild is offered as an update. A pinned digest the registry no longer has is an alarm too: scans
 * couldn't pull it. The SonarScanner CLI is a zip per architecture, pinned by the SHA-256 SonarSource publishes beside
 * it: another one for the pinned version is an alarm as well.
 *
 * Reads GitHub's releases API (GH_TOKEN or GITHUB_TOKEN when set, else anonymous: 60 requests an hour, it makes six),
 * Docker Hub, ghcr.io, public.ecr.aws, binaries.sonarsource.com (the SonarScanner CLI's checksums), nuget.org and
 * nodejs.org's release list. Nothing about the repository is sent.
 */
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

export interface ImagePin {
  kind: 'image';
  name: string;
  /** the source file, from the repository root */
  file: string;
  /** the GitHub repository whose releases date the versions */
  releases: string;
  /** the repository on Docker Hub: `aquasec/trivy`, `library/sonarqube` */
  image: string;
  /** a second registry that must serve the same digest: `ghcr.io/aquasecurity/trivy` */
  mirror?: string;
  /** a Docker official image: rebuilt under the same tag when its base image changes, so a new digest is no alarm */
  official?: boolean;
  /** a release's tag → the version written in the source; undefined for a tag that isn't one */
  version: (releaseTag: string) => string | undefined;
  /** the version → the image's tag */
  tag: (version: string) => string;
  /** the version in the source, its first group */
  versionAt: RegExp;
  /** the digest in the source, its first group */
  digestAt: RegExp;
  /** only the releases of the pinned major: another one is a person's choice */
  sameMajor?: boolean;
}

/** A download pinned by the SHA-256 its publisher gives beside it, one file per architecture. */
export interface FilePin {
  kind: 'file';
  name: string;
  file: string;
  /** the GitHub repository whose releases date the versions */
  releases: string;
  version: (releaseTag: string) => string | undefined;
  versionAt: RegExp;
  /** each file: where its SHA-256 is published for a version, and where it is in the source (the first group) */
  files: { url: (version: string) => string; at: RegExp }[];
}

export interface NugetPin {
  kind: 'nuget';
  name: string;
  file: string;
  /** the package's ID on nuget.org */
  package: string;
  versionAt: RegExp;
}

/** A version written in several places that must agree: each `at` may match more than once (two FROM lines). */
export interface NodePin {
  kind: 'node';
  name: string;
  /** where the version is: every match's first group */
  sites: { file: string; at: RegExp }[];
  /** the repository on Docker Hub that must have the version's image */
  image: string;
  /** the version → the image's tag */
  tag: (version: string) => string;
}

export type Pin = ImagePin | FilePin | NugetPin | NodePin;

const scannerSha256 = (build: string) => (v: string) =>
  `https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${v}-${build}.zip.sha256`;

const semver = (tag: string) => (/^v?(\d+\.\d+\.\d+)$/.exec(tag) ?? [])[1];

export const PINS: Pin[] = [
  {
    kind: 'image',
    name: 'Trivy',
    file: 'src/trivy.mts',
    releases: 'aquasecurity/trivy',
    image: 'aquasec/trivy',
    mirror: 'ghcr.io/aquasecurity/trivy',
    version: semver,
    tag: (v) => v,
    versionAt: /TRIVY_VERSION = '([^']+)'/,
    digestAt: /aquasec\/trivy:\$\{TRIVY_VERSION\}@sha256:([0-9a-f]{64})/,
  },
  {
    kind: 'image',
    name: 'syft',
    file: 'src/sbom.mts',
    releases: 'anchore/syft',
    image: 'anchore/syft',
    mirror: 'ghcr.io/anchore/syft',
    version: semver,
    tag: (v) => `v${v}`,
    versionAt: /SYFT_VERSION = '([^']+)'/,
    digestAt: /anchore\/syft:v\$\{SYFT_VERSION\}@sha256:([0-9a-f]{64})/,
  },
  {
    // published on Docker Hub only (returntocorp/semgrep is the same repository under its old name)
    kind: 'image',
    name: 'Semgrep',
    file: 'src/semgrep.mts',
    releases: 'semgrep/semgrep',
    image: 'semgrep/semgrep',
    version: semver,
    tag: (v) => v,
    versionAt: /SEMGREP_VERSION = '([^']+)'/,
    digestAt: /semgrep\/semgrep:\$\{SEMGREP_VERSION\}@sha256:([0-9a-f]{64})/,
  },
  {
    kind: 'image',
    name: 'SonarQube',
    file: 'src/sonarqube-server.mts',
    releases: 'SonarSource/sonarqube',
    image: 'library/sonarqube',
    mirror: 'public.ecr.aws/docker/library/sonarqube',
    official: true,
    version: (t) => (/^\d+\.\d+\.\d+\.\d+$/.test(t) ? t : undefined),
    tag: (v) => `${v}-community`,
    versionAt: /SONARQUBE_VERSION = '([^']+)'/,
    digestAt: /sonarqube:\$\{SONARQUBE_VERSION\}-community@sha256:([0-9a-f]{64})/,
  },
  {
    // the zips, not SonarSource's image of it, which is amd64 only
    kind: 'file',
    name: 'SonarScanner CLI',
    file: 'src/sonarqube-server.mts',
    releases: 'SonarSource/sonar-scanner-cli',
    version: (t) => (/^\d+\.\d+\.\d+\.\d+$/.test(t) ? t : undefined),
    versionAt: /SONAR_SCANNER_VERSION = '([^']+)'/,
    files: [
      { url: scannerSha256('linux-x64'), at: /amd64: '([0-9a-f]{64})'/ },
      { url: scannerSha256('linux-aarch64'), at: /arm64: '([0-9a-f]{64})'/ },
    ],
  },
  {
    // the image the SonarScanner CLI runs in
    kind: 'image',
    name: "SonarScanner's Node.js",
    file: 'src/sonarqube-server.mts',
    releases: 'nodejs/node',
    image: 'library/node',
    mirror: 'public.ecr.aws/docker/library/node',
    official: true,
    sameMajor: true,
    version: semver,
    tag: (v) => `${v}-slim`,
    versionAt: /SONAR_SCANNER_NODE_VERSION = '([^']+)'/,
    digestAt: /node:\$\{SONAR_SCANNER_NODE_VERSION\}-slim@sha256:([0-9a-f]{64})/,
  },
  {
    kind: 'nuget',
    name: 'SonarScanner for .NET',
    file: 'src/sonarqube-server.mts',
    package: 'dotnet-sonarscanner',
    versionAt: /SONAR_SCANNER_DOTNET_VERSION = '([^']+)'/,
  },
  {
    // the Node.js of scanboard's own image and of .nvmrc: the newest release of the same major (another major is a
    // person's choice, eol says when). Node's releases, with their day, from nodejs.org
    kind: 'node',
    name: 'Node.js',
    sites: [
      { file: 'Dockerfile', at: /^FROM node:(\d+\.\d+\.\d+)-alpine\b/m },
      { file: '.nvmrc', at: /^(\d+\.\d+\.\d+)$/m },
    ],
    image: 'library/node',
    tag: (v) => `${v}-alpine`,
  },
];

// ---------- pure: versions, the choice, the source

/** Numeric segments compared as numbers (`1.190.0` after `1.99.0`), `_` and `-` as separators. */
export function compareVersions(a: string, b: string): number {
  const [x, y] = [a.split(/[._-]/), b.split(/[._-]/)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const [p, q] = [x[i] ?? '0', y[i] ?? '0'];
    const d = /^\d+$/.test(p) && /^\d+$/.test(q) ? Number(p) - Number(q) : p.localeCompare(q);
    if (d) return Math.sign(d);
  }
  return 0;
}

export interface Release {
  version: string;
  /** ISO date-time */
  published: string;
}

export interface Choice {
  /** the highest release newer than the current one and out long enough */
  ready?: Release;
  /** the releases newer than both, not out long enough yet, each with the day it will be: the soonest first */
  waiting: (Release & { readyOn: string })[];
}

const DAY = 24 * 60 * 60 * 1000;

export function choose(current: string, releases: Release[], now: number, minAgeDays: number): Choice {
  const newer = releases.filter((r) => compareVersions(r.version, current) > 0).sort((a, b) => compareVersions(b.version, a.version));
  const readyAt = (r: Release) => Date.parse(r.published) + minAgeDays * DAY;
  const ready = newer.find((r) => readyAt(r) <= now);
  const waiting = newer
    .filter((r) => readyAt(r) > now && (!ready || compareVersions(r.version, ready.version) > 0))
    .reverse()
    .map((r) => ({ ...r, readyOn: new Date(readyAt(r)).toISOString().slice(0, 10) }));
  return { ...(ready ? { ready } : {}), waiting };
}

/** The first group of `at`'s single match in `source`, or why not. */
export function readGroup(source: string, at: RegExp): string {
  const all = [...source.matchAll(new RegExp(at.source, 'g'))];
  if (all.length !== 1) throw new Error(`${at} matches ${all.length} times`);
  return all[0][1];
}

/** `source` with the first group of `at`'s single match set to `value`. */
export function writeGroup(source: string, at: RegExp, value: string): string {
  readGroup(source, at);
  const m = new RegExp(at.source, 'd').exec(source)!;
  const [start, end] = m.indices![1]!;
  return source.slice(0, start) + value + source.slice(end);
}

const everyMatch = (at: RegExp) => new RegExp(at.source, at.flags.includes('g') ? at.flags : `${at.flags}g`);

/** The first group of each of `at`'s matches in `source`: at least one. */
export function readGroups(source: string, at: RegExp): string[] {
  const all = [...source.matchAll(everyMatch(at))].map((m) => m[1]);
  if (!all.length) throw new Error(`${at} matches nothing`);
  return all;
}

/** `source` with the first group of each of `at`'s matches set to `value`. */
export function writeGroups(source: string, at: RegExp, value: string): string {
  readGroups(source, at);
  return source.replace(everyMatch(at), (whole, group: string) => whole.replace(group, () => value));
}

/** The one version a Node.js pin's files name, or which says what when they disagree. */
export function nodeVersion(pin: NodePin, read: (file: string) => string): string {
  const found = pin.sites.flatMap((s) => readGroups(read(s.file), s.at).map((v) => `${s.file} ${v}`));
  const versions = new Set(found.map((f) => f.split(' ').pop()!));
  if (versions.size !== 1) throw new Error(`the versions differ: ${found.join(', ')}`);
  return [...versions][0];
}

/** A Node.js pin's state: the ready release, once Docker Hub has its image (`hub`, by tag). */
export function decideNode(pin: NodePin, choice: Choice, hub: Lookup): Decision {
  const notes = waitingNotes(choice);
  const ready = choice.ready;
  if (!ready) return { status: 'current', notes };
  if (!hub[pin.tag(ready.version)])
    return {
      status: 'current',
      notes: [...notes, `${ready.version} is released but has no ${pin.tag(ready.version)} image on Docker Hub yet`],
    };
  return {
    status: 'update',
    to: { version: ready.version },
    notes: [...notes, `released ${ready.published.slice(0, 10)}; ${pin.sites.map((s) => s.file).join(' and ')} move together`],
  };
}

/** "1.189.0 ready on 2026-12-23, 1.190.0 on 2026-12-31": the releases not out long enough yet */
export const waitingNotes = (c: Choice): string[] =>
  c.waiting.length
    ? [`not out long enough yet: ${c.waiting.map((w, i) => `${w.version} ${i ? 'on' : 'ready on'} ${w.readyOn}`).join(', ')}`]
    : [];

/** What the registries answered, by reference (a tag or a digest): the digest, or null when it isn't there. */
export type Lookup = Record<string, string | null>;

export type Status = 'current' | 'update' | 'rebuilt' | 'alarm';

export interface Decision {
  status: Status;
  /** what to write: the version and, for an image, the digest, for files their SHA-256s in the pin's order */
  to?: { version: string; digest?: string; sha256s?: string[] };
  /** said under the pin's line */
  notes: string[];
}

/**
 * An image pin's state from what the registries answered: `hub` (Docker Hub) and `mirror`, each by reference. Needs
 * the current version's tag and the pinned digest in `hub`, and the ready release's tag in both when there is one.
 */
export function decideImage(
  pin: ImagePin,
  current: { version: string; digest: string },
  choice: Choice,
  hub: Lookup,
  mirror: Lookup,
): Decision {
  const notes: string[] = [];
  const short = (d: string | null | undefined) => (d ? `${d.slice(0, 19)}…` : 'none');
  const tagNow = pin.tag(current.version);
  notes.push(...waitingNotes(choice));
  if (hub[`sha256:${current.digest}`] === null)
    return { status: 'alarm', notes: [...notes, `the pinned digest is gone from Docker Hub: scans can't pull it`] };
  const nowDigest = hub[tagNow];
  let rebuilt: Decision | undefined;
  if (nowDigest && nowDigest !== `sha256:${current.digest}`) {
    if (!pin.official)
      return {
        status: 'alarm',
        notes: [
          ...notes,
          `the tag ${tagNow} now points to ${short(nowDigest)}, not the pinned ${short(`sha256:${current.digest}`)}: a release re-pushed, or the registry compromised. Nothing moves for ${pin.name} until a person has checked the project's announcements.`,
        ],
      };
    const copy = pin.mirror ? mirror[tagNow] : nowDigest;
    if (copy !== nowDigest)
      return { status: 'alarm', notes: [...notes, `${pin.mirror} gives ${short(copy)} for ${tagNow}, Docker Hub ${short(nowDigest)}`] };
    rebuilt = {
      status: 'rebuilt',
      to: { version: current.version, digest: nowDigest.slice('sha256:'.length) },
      notes: [...notes, `Docker rebuilt ${tagNow} (an official image: a new base image), ${short(nowDigest)}`],
    };
  }
  const ready = choice.ready;
  if (!ready) return rebuilt ?? { status: 'current', notes };
  const tag = pin.tag(ready.version);
  const digest = hub[tag];
  if (!digest)
    return rebuilt ?? { status: 'current', notes: [...notes, `${ready.version} is released but has no image on Docker Hub yet`] };
  if (pin.mirror && mirror[tag] !== digest)
    return {
      status: 'alarm',
      notes: [...notes, `${pin.mirror} gives ${short(mirror[tag])} for ${tag}, Docker Hub ${short(digest)}: not moved`],
    };
  const age = `released ${ready.published.slice(0, 10)}`;
  return {
    status: 'update',
    to: { version: ready.version, digest: digest.slice('sha256:'.length) },
    notes: [...notes, `${age}; ${pin.mirror ? `Docker Hub and ${pin.mirror.split('/')[0]} agree` : 'Docker Hub only'}: ${short(digest)}`],
  };
}

/**
 * A file pin's state: `pinned`, the SHA-256s in the source, against the ones published for the current version and for
 * the ready one (null: not published), all in the pin's order.
 */
export function decideFiles(pin: FilePin, pinned: string[], choice: Choice, now: (string | null)[], next: (string | null)[]): Decision {
  const notes = waitingNotes(choice);
  if (now.some((sha, i) => sha !== pinned[i]))
    return {
      status: 'alarm',
      notes: [
        ...notes,
        `the SHA-256s published for the pinned version aren't the pinned ones: files replaced or gone. Nothing moves for ${pin.name} until a person has checked the project's announcements.`,
      ],
    };
  const ready = choice.ready;
  if (!ready) return { status: 'current', notes };
  const sha256s = next.filter((sha) => sha !== null);
  if (sha256s.length !== pin.files.length)
    return { status: 'current', notes: [...notes, `${ready.version} is released but not all its files are published yet`] };
  return {
    status: 'update',
    to: { version: ready.version, sha256s },
    notes: [...notes, `released ${ready.published.slice(0, 10)}; the SHA-256s its publisher gives`],
  };
}

// ---------- the network

const ACCEPT = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');

/** The digest a registry gives for a tag or digest of `repository` (`aquasec/trivy`, `ghcr.io/aquasecurity/trivy`), null when it has none. */
async function digestOf(repository: string, ref: string): Promise<string | null> {
  const first = repository.split('/')[0];
  const [registry, repo] = first.includes('.') ? [first, repository.slice(first.length + 1)] : ['docker.io', repository];
  const tokenUrl =
    registry === 'docker.io'
      ? `https://auth.docker.io/token?service=registry.docker.io&scope=repository:${repo}:pull`
      : `https://${registry}/token?scope=repository:${repo}:pull`;
  const auth = await fetch(tokenUrl);
  if (!auth.ok) throw new Error(`${registry}: no pull token for ${repo} (HTTP ${auth.status})`);
  const { token } = (await auth.json()) as { token: string };
  const host = registry === 'docker.io' ? 'registry-1.docker.io' : registry;
  const res = await fetch(`https://${host}/v2/${repo}/manifests/${ref}`, {
    method: 'HEAD',
    headers: { Authorization: `Bearer ${token}`, Accept: ACCEPT },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`${registry}: ${repo}:${ref} answered HTTP ${res.status}`);
  return res.headers.get('docker-content-digest');
}

/** The SHA-256 published at `url`, null when there's none. */
async function publishedSha256(url: string): Promise<string | null> {
  const res = await fetch(url);
  // the bucket answers 403 for a file it doesn't have
  if (res.status === 404 || res.status === 403) return null;
  const sha = res.ok ? /^[0-9a-f]{64}\b/.exec(await res.text())?.[0] : undefined;
  if (!sha) throw new Error(`${url}: no SHA-256 (HTTP ${res.status})`);
  return sha;
}

async function githubReleases(repo: string, pin: ImagePin | FilePin): Promise<Release[]> {
  const token = process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN;
  const res = await fetch(`https://api.github.com/repos/${repo}/releases?per_page=30`, {
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'scanboard-pins',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
  if (!res.ok)
    throw new Error(`GitHub: ${repo}'s releases answered HTTP ${res.status}${res.status === 403 ? ' (rate limit: set GH_TOKEN)' : ''}`);
  const list = (await res.json()) as { tag_name: string; published_at: string; draft: boolean; prerelease: boolean }[];
  return list.flatMap((r) => {
    const version = !r.draft && !r.prerelease ? pin.version(r.tag_name) : undefined;
    return version ? [{ version, published: r.published_at }] : [];
  });
}

/** Node.js's releases of one major, from nodejs.org's list (a day each, no time). */
async function nodeReleases(major: string): Promise<Release[]> {
  const res = await fetch('https://nodejs.org/dist/index.json');
  if (!res.ok) throw new Error(`nodejs.org: the release list answered HTTP ${res.status}`);
  const list = (await res.json()) as { version: string; date: string }[];
  return list.flatMap((r) => {
    const version = r.version.replace(/^v/, '');
    return version.split('.')[0] === major ? [{ version, published: `${r.date}T00:00:00Z` }] : [];
  });
}

async function nugetReleases(id: string): Promise<Release[]> {
  const index = (await (await fetch(`https://api.nuget.org/v3/registration5-gz-semver2/${id.toLowerCase()}/index.json`)).json()) as {
    items: { '@id': string; items?: { catalogEntry: { version: string; published: string; listed?: boolean } }[] }[];
  };
  const pages = await Promise.all(
    index.items.map(async (p) => p.items ?? ((await (await fetch(p['@id'])).json()) as typeof p).items ?? []),
  );
  return pages
    .flat()
    .map((i) => i.catalogEntry)
    .filter((e) => e.listed !== false && !e.version.includes('-'))
    .map((e) => ({ version: e.version, published: e.published }));
}

// ---------- main

interface Planned {
  pin: Pin;
  current: string;
  decision?: Decision;
  error?: string;
}

async function plan(pin: Pin, read: (file: string) => string, now: number, minAge: number): Promise<Planned> {
  if (pin.kind === 'node') {
    let current = '?';
    try {
      current = nodeVersion(pin, read);
      const choice = choose(current, await nodeReleases(current.split('.')[0]), now, minAge);
      const hub: Lookup = {};
      if (choice.ready) hub[pin.tag(choice.ready.version)] = await digestOf(pin.image, pin.tag(choice.ready.version));
      return { pin, current, decision: decideNode(pin, choice, hub) };
    } catch (e) {
      return { pin, current, error: (e as Error).message };
    }
  }
  const source = read(pin.file);
  const current = readGroup(source, pin.versionAt);
  try {
    if (pin.kind === 'nuget') {
      const choice = choose(current, await nugetReleases(pin.package), now, minAge);
      const notes = waitingNotes(choice);
      return {
        pin,
        current,
        decision: choice.ready
          ? {
              status: 'update',
              to: { version: choice.ready.version },
              notes: [`released ${choice.ready.published.slice(0, 10)} on nuget.org`, ...notes],
            }
          : { status: 'current', notes },
      };
    }
    const releases = await githubReleases(pin.releases, pin);
    if (pin.kind === 'file') {
      const choice = choose(current, releases, now, minAge);
      const published = (v: string) => Promise.all(pin.files.map((f) => publishedSha256(f.url(v))));
      const pinned = pin.files.map((f) => readGroup(source, f.at));
      return {
        pin,
        current,
        decision: decideFiles(pin, pinned, choice, await published(current), choice.ready ? await published(choice.ready.version) : []),
      };
    }
    const digest = readGroup(source, pin.digestAt);
    const major = (v: string) => v.split('.')[0];
    const eligible = pin.sameMajor ? releases.filter((r) => major(r.version) === major(current)) : releases;
    const choice = choose(current, eligible, now, minAge);
    const refs = [pin.tag(current), `sha256:${digest}`, ...(choice.ready ? [pin.tag(choice.ready.version)] : [])];
    const hub: Lookup = {};
    const mirror: Lookup = {};
    for (const ref of refs) hub[ref] = await digestOf(pin.image, ref);
    if (pin.mirror) for (const ref of refs.filter((r) => !r.startsWith('sha256:'))) mirror[ref] = await digestOf(pin.mirror, ref);
    return { pin, current, decision: decideImage(pin, { version: current, digest }, choice, hub, mirror) };
  } catch (e) {
    return { pin, current, error: (e as Error).message };
  }
}

async function main(): Promise<number> {
  const { values: opts } = parseArgs({
    options: { write: { type: 'boolean' }, 'min-age': { type: 'string', default: '14' }, 'no-verify': { type: 'boolean' } },
  });
  const minAge = Number(opts['min-age']);
  if (!Number.isInteger(minAge) || minAge < 0) {
    console.error('--min-age takes a number of days');
    return 2;
  }
  const root = join(import.meta.dirname, '..');
  const read = (f: string) => readFileSync(join(root, f), 'utf8');
  const now = Date.now();
  const planned: Planned[] = [];
  for (const pin of PINS) planned.push(await plan(pin, read, now, minAge));

  const width = Math.max(...PINS.map((p) => p.name.length));
  const MARK: Record<Status | 'error', string> = { current: '✔', update: '↑', rebuilt: '↻', alarm: '✖', error: '✖' };
  console.log(`The pinned scanners and Node.js (releases out for ${minAge} days or more):\n`);
  for (const p of planned) {
    const status = p.error ? 'error' : p.decision!.status;
    const to = p.decision?.to && p.decision.to.version !== p.current ? ` → ${p.decision.to.version}` : '';
    console.log(`  ${MARK[status]} ${p.pin.name.padEnd(width)}  ${p.current}${to}${status === 'rebuilt' ? ' (rebuilt)' : ''}`);
    for (const n of p.error ? [p.error] : p.decision!.notes) console.log(`      ${n}`);
  }
  const moves = planned.filter((p) => p.decision?.to);
  const problems = planned.filter((p) => p.error || p.decision?.status === 'alarm');
  if (!opts.write) {
    console.log(moves.length ? `\n${moves.length} to move: pnpm pins --write (then pnpm verify runs).` : '\nNothing to move.');
    return problems.length ? 2 : moves.length ? 1 : 0;
  }
  if (!moves.length) {
    console.log('\nNothing to move.');
    return problems.length ? 2 : 0;
  }

  // write: each file once, with every move in it; the README's examples follow the image tags
  const files = new Map<string, string>();
  let readme = read('README.md');
  for (const { pin, current, decision } of moves) {
    const to = decision!.to!;
    if (pin.kind === 'node') {
      for (const s of pin.sites) files.set(s.file, writeGroups(files.get(s.file) ?? read(s.file), s.at, to.version));
      continue;
    }
    let source = files.get(pin.file) ?? read(pin.file);
    source = writeGroup(source, pin.versionAt, to.version);
    if (pin.kind === 'image') {
      source = writeGroup(source, pin.digestAt, to.digest!);
      const name = pin.image.replace(/^library\//, '');
      readme = readme.split(`${name}:${pin.tag(current)}@sha256:`).join(`${name}:${pin.tag(to.version)}@sha256:`);
    }
    if (pin.kind === 'file') for (const [i, f] of pin.files.entries()) source = writeGroup(source, f.at, to.sha256s![i]);
    files.set(pin.file, source);
  }
  for (const [f, s] of files) writeFileSync(join(root, f), s);
  writeFileSync(join(root, 'README.md'), readme);
  const changed = [...files.keys(), 'README.md'];
  // pnpm is a .cmd on Windows, which runs only through a shell: one command line there, of these fixed arguments
  const pnpm = (args: string[]) =>
    (process.platform === 'win32'
      ? spawnSync(`pnpm ${args.map((a) => `"${a}"`).join(' ')}`, { cwd: root, stdio: 'inherit', shell: true })
      : spawnSync('pnpm', args, { cwd: root, stdio: 'inherit' })
    ).status;
  // --ignore-unknown: the Dockerfile and .nvmrc are no language Prettier knows
  pnpm(['exec', 'prettier', '--write', '--ignore-unknown', ...changed]);
  console.log(`\nWritten: ${changed.join(', ')}. For the CHANGELOG:\n`);
  console.log(
    `- The pins: ${moves.map(({ pin, current, decision }) => (decision!.status === 'rebuilt' ? `${pin.name} ${current} rebuilt` : `${pin.name} ${decision!.to!.version} (was ${current})`)).join(', ')}.`,
  );
  if (opts['no-verify']) return problems.length ? 2 : 0;
  console.log('\npnpm verify:');
  const verified = pnpm(['verify']);
  if (verified !== 0) {
    console.error('\npnpm verify failed: the files above are changed and not committed (git diff; git checkout -- them to undo).');
    return 1;
  }
  return problems.length ? 2 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = await main();
