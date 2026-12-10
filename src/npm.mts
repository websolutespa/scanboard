/**
 * What scanboard reads from an npm project to audit it: the JSON of `npm audit --json` (npm 7 and later: report
 * version 2) and the installed versions in package-lock.json. Pure functions, tested on recorded output
 * (test/samples/npm-audit-*.json); the commands run in run.mts (auditNode), the findings come from fromNpmAudit in
 * findings.mts.
 *
 * Version 2 is keyed by package, not by advisory: each vulnerable package lists in `via` the advisories on it (objects)
 * and the vulnerable packages it depends on (names), in `effects` the vulnerable packages that depend on it. It has
 * no installed versions (package-lock.json does), no paths and no patched version: the advisory's vulnerable range
 * and npm's own `fixAvailable` stand in for it.
 */
import { compareVersions, lowestAbove } from './osv.mjs';
import { byCodeUnit } from './text.mjs';

export interface NpmAdvisory {
  /** npm's advisory number */
  source: number;
  /** the vulnerable package */
  name: string;
  dependency?: string;
  title: string;
  /** https://github.com/advisories/GHSA-… */
  url?: string;
  severity: 'info' | 'low' | 'moderate' | 'high' | 'critical';
  cwe?: string[];
  cvss?: { score?: number; vectorString?: string | null };
  /** the vulnerable versions, a semver range: "<4.17.21", ">=6.7.0 <=6.14.1" */
  range?: string;
}

/** What `npm audit fix` would install to fix it: a package (this one, or the direct dependency over it) and a version. */
export type NpmFixAvailable = boolean | { name: string; version: string; isSemVerMajor?: boolean };

export interface NpmVulnerability {
  name: string;
  severity: NpmAdvisory['severity'];
  isDirect: boolean;
  via: (NpmAdvisory | string)[];
  effects: string[];
  range?: string;
  /** where it's installed: "node_modules/qs", "node_modules/mocha/node_modules/debug" */
  nodes: string[];
  fixAvailable: NpmFixAvailable;
}

export interface NpmAuditReport {
  auditReportVersion: 2;
  vulnerabilities: Record<string, NpmVulnerability>;
  metadata?: unknown;
}

/** The parts of package-lock.json (lockfile version 2 or 3) scanboard reads: each installed package's version. */
export interface PackageLock {
  lockfileVersion?: number;
  packages?: Record<string, { version?: string }>;
}

/**
 * The report, or what's wrong with it. Anything but npm 7+'s report (npm 6's, an error object, pnpm's) must never
 * read as "clean": an error report has no `vulnerabilities`, and npm 6's has `advisories` instead.
 */
export function checkNpmReport(report: unknown): NpmAuditReport | string {
  if (typeof report !== 'object' || report === null) return 'not a JSON object';
  const r = report as Record<string, unknown>;
  const error = r.error as { summary?: string; code?: string } | undefined;
  if (error) return `npm reported an error${error.code ? ` (${error.code})` : ''}: ${error.summary ?? JSON.stringify(error).slice(0, 200)}`;
  if ('advisories' in r) return 'a report in npm 6 format: npm 7 or later is needed';
  if (r.auditReportVersion !== 2 || typeof r.vulnerabilities !== 'object' || r.vulnerabilities === null)
    return `an unexpected report (auditReportVersion ${String(r.auditReportVersion)})`;
  return report as NpmAuditReport;
}

/** The advisories a report lists (each once: an advisory is listed in its own package's `via`). */
export function npmAdvisories(report: NpmAuditReport): NpmAdvisory[] {
  const seen = new Map<number, NpmAdvisory>();
  for (const v of Object.values(report.vulnerabilities))
    for (const a of v.via) if (typeof a === 'object' && !seen.has(a.source)) seen.set(a.source, a);
  return [...seen.values()];
}

/** The installed versions of these nodes (package-lock.json's keys), each once; none when the lockfile has no `packages`. */
export function installedVersions(lock: PackageLock | undefined, nodes: string[]): string[] {
  return [...new Set(nodes.map((n) => lock?.packages?.[n]?.version).filter((v): v is string => !!v))];
}

/**
 * The first version out of an advisory's vulnerable range: the upper bound of a `<X` part ("<4.17.21",
 * ">=4.0.0 <4.17.21"); of several parts ("<1.2.3 || >=2.0.0 <2.1.0"), the lowest above what's installed. An
 * inclusive bound ("<=4.17.23") says which versions are vulnerable, not which one fixes it: none.
 */
export function fixedFromRange(range: string | undefined, installed: string[]): string | undefined {
  if (!range) return undefined;
  const bounds = range
    .split('||')
    .map((part) => /(?:^|\s)<\s*v?(\d[\w.+-]*)\s*$/.exec(part.trim())?.[1])
    .filter((v): v is string => !!v);
  // above the highest installed version: one release that fixes every copy
  return lowestAbove(bounds, [...installed].sort(compareVersions).at(-1));
}

/**
 * The direct dependencies that pull a vulnerable package in: up its `effects` (the vulnerable packages that depend on
 * it) to the ones the project lists itself. Through a dependent that isn't vulnerable itself the chain stops there:
 * that one isn't named.
 */
export function directDependents(report: NpmAuditReport, name: string): string[] {
  const found = new Set<string>();
  const seen = new Set<string>();
  const walk = (n: string) => {
    if (seen.has(n)) return;
    seen.add(n);
    const v = report.vulnerabilities[n];
    if (!v) return;
    if (v.isDirect && n !== name) found.add(n);
    for (const e of v.effects ?? []) walk(e);
  };
  walk(name);
  return [...found].sort(byCodeUnit);
}
