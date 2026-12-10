/**
 * What scanboard reads from a PHP project to audit it: `composer audit --format=json --locked` (from composer.lock, no
 * vendor/ needed) and the lockfile itself, which gives what the report leaves out: the locked versions, whether a
 * package is a dev one (`packages-dev`: only the require-dev tree needs it), and which of the project's own
 * requirements pull a package in.
 *
 * The report, as Composer 2.11 writes it (test/samples/composer-audit.json):
 *
 *   { "advisories": { "<package>": [ { advisoryId: "PKSA-…", packageName, affectedVersions: ">=8.0.0,<8.0.1|<7.15.2",
 *       title, cve, link, reportedAt, sources: [{ name: "GitHub", remoteId: "GHSA-…" }], severity } ] },
 *     "abandoned": { "<package>": "<replacement>" | null }, … }
 *
 * `severity` is null for advisories only FriendsOfPHP/security-advisories has (OSV fills it in); PHP writes an empty
 * map as `[]`, and a filtered list as an object keyed by index. Pure, tested in test/composer.test.ts.
 */
import { compareVersions } from './osv.mjs';
import { byCodeUnit } from './text.mjs';

export interface ComposerAdvisory {
  /** Packagist's own ID: PKSA-… */
  advisoryId: string;
  packageName: string;
  /** Composer constraints, `|` between alternatives, `,` (or a space) within one: ">=3.0.0,<3.4.3|<2.15.3" */
  affectedVersions: string;
  title: string;
  cve?: string | null;
  link?: string | null;
  reportedAt?: string;
  sources?: { name: string; remoteId: string }[];
  severity?: string | null;
}

export interface ComposerAuditReport {
  advisories: Record<string, ComposerAdvisory[] | Record<string, ComposerAdvisory>> | [];
  /** package → its suggested replacement (null: none suggested); absent when the project's config ignores them */
  abandoned?: Record<string, string | null> | [];
}

export interface ComposerLockPackage {
  name: string;
  version: string;
  require?: Record<string, string>;
}
export interface ComposerLock {
  packages?: ComposerLockPackage[];
  'packages-dev'?: ComposerLockPackage[];
}
export interface ComposerJson {
  require?: Record<string, string>;
  'require-dev'?: Record<string, string>;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null;

/** The report, or why it isn't one: an error or another shape must never read as "clean". */
export function checkComposerReport(report: unknown): ComposerAuditReport | string {
  if (!isObject(report) || Array.isArray(report)) return 'not a JSON object';
  if (!('advisories' in report) || !isObject(report.advisories))
    return `no "advisories" in the report (keys: ${Object.keys(report).join(', ') || 'none'})`;
  if (Array.isArray(report.advisories) && report.advisories.length) return '"advisories" is a list, not a map by package';
  return report as unknown as ComposerAuditReport;
}

/** Every advisory in the report, one entry per advisory and package. */
export function composerAdvisories(report: ComposerAuditReport): ComposerAdvisory[] {
  return Object.values(report.advisories).flatMap((list) => Object.values(list));
}

/** Abandoned packages and their suggested replacements. */
export function abandonedPackages(report: ComposerAuditReport): { name: string; replacement?: string }[] {
  return Object.entries(report.abandoned ?? {}).map(([name, replacement]) => ({
    name,
    replacement: typeof replacement === 'string' && replacement ? replacement : undefined,
  }));
}

const GHSA = /GHSA(-[0-9a-z]{4}){3}/i;
/** The advisory's GHSA: from its GitHub source, else its link. */
export const ghsaOf = (a: ComposerAdvisory) =>
  a.sources?.find((s) => GHSA.test(s.remoteId))?.remoteId.match(GHSA)?.[0] ?? a.link?.match(GHSA)?.[0];

/** "v3.4.0" → "3.4.0": Composer keeps the tag's prefix in the lockfile, advisories don't. */
export const plainVersion = (v: string) => v.replace(/^v(?=\d)/i, '');

/**
 * The version that fixes `installed` according to the advisory's own constraints: the upper bound (`<X`) of the
 * alternative that matches it. None when no alternative matches, or the matching one has no `<` bound (`<=X`: no fix
 * in that line).
 */
export function fixedFromConstraint(affected: string, installed: string | undefined): string | undefined {
  if (!installed || !/^\d/.test(plainVersion(installed))) return undefined;
  const version = plainVersion(installed);
  for (const alternative of affected.split(/\|\|?/)) {
    const conditions = alternative
      .split(/[\s,]+/)
      .filter(Boolean)
      .map((c) => /^(>=|<=|>|<|==|=|!=)?v?(.+)$/.exec(c))
      .filter((m): m is RegExpExecArray => !!m)
      .map((m) => ({ op: m[1] ?? '=', v: m[2] }));
    if (!conditions.length) continue;
    const holds = conditions.every(({ op, v }) => {
      const d = compareVersions(version, v);
      return op === '>=' ? d >= 0 : op === '<=' ? d <= 0 : op === '>' ? d > 0 : op === '<' ? d < 0 : op === '!=' ? d !== 0 : d === 0;
    });
    if (holds) return conditions.find((c) => c.op === '<')?.v;
  }
  return undefined;
}

/** Platform requirements (php, ext-mbstring, lib-icu, composer-plugin-api): not packages. */
const isPlatform = (name: string) =>
  /^(php(-64bit|-ipv6|-zts|-debug)?|hhvm|composer(-plugin|-runtime)?-api|composer|(ext|lib)-.+)$/i.test(name);

export interface LockedPackage {
  version: string;
  /** only the require-dev tree needs it */
  dev: boolean;
  /** required by the project's composer.json itself */
  direct: boolean;
  /** the project's own requirements that pull it in (itself, when direct) */
  via: string[];
}

/** Each locked package (by lowercase name): version, dev or not, and the project's requirements that pull it in. */
export function lockedPackages(lock: ComposerLock | undefined, manifest: ComposerJson | undefined): Map<string, LockedPackage> {
  const all = [...(lock?.packages ?? []).map((p) => ({ p, dev: false })), ...(lock?.['packages-dev'] ?? []).map((p) => ({ p, dev: true }))];
  const roots = new Set(
    [...Object.keys(manifest?.require ?? {}), ...Object.keys(manifest?.['require-dev'] ?? {})]
      .filter((n) => !isPlatform(n))
      .map((n) => n.toLowerCase()),
  );
  // who requires whom, upwards
  const requiredBy = new Map<string, Set<string>>();
  for (const { p } of all)
    for (const dep of Object.keys(p.require ?? {})) {
      const d = dep.toLowerCase();
      if (!requiredBy.has(d)) requiredBy.set(d, new Set());
      requiredBy.get(d)!.add(p.name.toLowerCase());
    }
  const viaOf = (name: string) => {
    const found = new Set<string>();
    const seen = new Set([name]);
    const queue = [name];
    while (queue.length) {
      const n = queue.shift()!;
      if (roots.has(n)) found.add(n);
      for (const up of requiredBy.get(n) ?? []) if (!seen.has(up)) (seen.add(up), queue.push(up));
    }
    return [...found].sort(byCodeUnit);
  };
  return new Map(
    all.map(({ p, dev }) => {
      const name = p.name.toLowerCase();
      return [name, { version: p.version, dev, direct: roots.has(name), via: viaOf(name) }];
    }),
  );
}
