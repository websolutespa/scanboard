/**
 * OSV (https://osv.dev), to fill what an ecosystem's own audit tool leaves out: the severity of a Python advisory
 * (pip-audit gives none), the fixed version of a NuGet one (`dotnet list package --vulnerable` gives none), the CVEs
 * of a GHSA whose tool names none (npm, yarn 4, bun: exploit.mts looks KEV and EPSS up by them).
 *
 * Only advisory IDs leave the machine (GET /v1/vulns/<id>), never a package list. Answers are cached for 7 days in
 * <dataDir>/security/osv-cache.json; unreachable, a lookup gives nothing and the finding says so, never an error.
 *
 * Parsing, severity, fixed versions and the CVSS 3.x score are pure functions, tested on recorded records
 * (test/samples/osv-*.json).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import type { Severity } from './findings.mjs';

/** What scanboard uses of an OSV record. */
export interface OsvInfo {
  id: string;
  aliases: string[];
  summary?: string;
  /** GitHub's label on GHSA records: LOW, MODERATE, HIGH, CRITICAL */
  label?: string;
  /** a CVSS 3.x vector, "CVSS:3.1/AV:N/…" */
  cvss3?: string;
  /** the weaknesses GitHub names on GHSA records: "CWE-79" */
  cwe?: string[];
  /** fixed versions per package, from ECOSYSTEM and SEMVER ranges (not git commits) */
  fixed: { ecosystem: string; name: string; versions: string[] }[];
}

interface OsvRecord {
  id: string;
  aliases?: string[];
  summary?: string;
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string; cwe_ids?: string[] };
  affected?: { package?: { ecosystem?: string; name?: string }; ranges?: { type?: string; events?: Record<string, string>[] }[] }[];
}

export function parseOsv(record: OsvRecord): OsvInfo {
  return {
    id: record.id,
    aliases: record.aliases ?? [],
    summary: record.summary?.trim() || undefined,
    label: record.database_specific?.severity?.toUpperCase(),
    cvss3: record.severity?.find((s) => s.type === 'CVSS_V3')?.score,
    ...(record.database_specific?.cwe_ids?.length ? { cwe: record.database_specific.cwe_ids } : {}),
    fixed: (record.affected ?? []).map((a) => ({
      ecosystem: a.package?.ecosystem ?? '',
      name: a.package?.name ?? '',
      versions: (a.ranges ?? [])
        .filter((r) => r.type === 'ECOSYSTEM' || r.type === 'SEMVER')
        .flatMap((r) => (r.events ?? []).map((e) => e.fixed).filter((v): v is string => !!v)),
    })),
  };
}

const LABELS: Record<string, Severity> = { LOW: 'low', MODERATE: 'medium', MEDIUM: 'medium', HIGH: 'high', CRITICAL: 'critical' };

/**
 * A finding's severity and score from an OSV record: the GHSA label when there is one (GitHub reviews it), else the
 * bucket of the CVSS 3.x score; the score whenever there is a vector.
 */
export function osvSeverity(info: OsvInfo | undefined): { severity?: Severity; score?: number } {
  if (!info) return {};
  const score = info.cvss3 ? cvss3BaseScore(info.cvss3) : undefined;
  const severity = (info.label && LABELS[info.label]) || (score !== undefined ? scoreBucket(score) : undefined);
  return { severity, score };
}

const scoreBucket = (s: number): Severity => (s >= 9 ? 'critical' : s >= 7 ? 'high' : s >= 4 ? 'medium' : s > 0 ? 'low' : 'note');

/**
 * The version that fixes a package in a record (ecosystem and name compared as OSV does: case-insensitively): the
 * lowest fixed version above the installed one. An advisory often has one range per release line (2.1.x, 5.1.x…),
 * so the lowest of all can be older than what's installed.
 */
export function osvFixed(info: OsvInfo | undefined, ecosystem: string, name: string, installed?: string): string | undefined {
  const versions = (info?.fixed ?? [])
    .filter((f) => f.ecosystem.toLowerCase() === ecosystem.toLowerCase() && f.name.toLowerCase() === name.toLowerCase())
    .flatMap((f) => f.versions);
  return lowestAbove(versions, installed);
}

/** The lowest of these versions above `installed` (all of them when it's unknown). */
export function lowestAbove(versions: string[], installed?: string): string | undefined {
  return versions.filter((v) => !installed || compareVersions(v, installed) > 0).sort(compareVersions)[0];
}

/** Dotted versions compared part by part, numerically where both parts are numbers ("4.10.0" after "4.9.1"). */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.+-]/);
  const pb = b.split(/[.+-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const [x, y] = [pa[i] ?? '0', pb[i] ?? '0'];
    const [nx, ny] = [Number(x), Number(y)];
    // the same letters then a number (Alpine's revisions, r9 and r12): by the number
    const [lx, ly] = [/^([a-z]+)(\d+)$/i.exec(x), /^([a-z]+)(\d+)$/i.exec(y)];
    const d =
      !Number.isNaN(nx) && !Number.isNaN(ny) ? nx - ny : lx && ly && lx[1] === ly[1] ? Number(lx[2]) - Number(ly[2]) : x.localeCompare(y);
    if (d) return d;
  }
  return 0;
}

// ---------- CVSS 3.x base score (FIRST's specification, 3.0 and 3.1 alike for the base metrics)

const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

/** CVSS 3.1's Roundup: the smallest number with one decimal that is equal to or higher than its input. */
function roundUp(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

/** The base score of a CVSS 3.x vector, or undefined when it isn't one. */
export function cvss3BaseScore(vector: string): number | undefined {
  const m = Object.fromEntries(
    vector
      .split('/')
      .slice(1)
      .map((p) => p.split(':') as [string, string]),
  );
  if (!/^CVSS:3\.[01]$/.test(vector.split('/')[0])) return undefined;
  const scope = m.S;
  const av = WEIGHTS.AV[m.AV as keyof typeof WEIGHTS.AV];
  const ac = WEIGHTS.AC[m.AC as keyof typeof WEIGHTS.AC];
  const ui = WEIGHTS.UI[m.UI as keyof typeof WEIGHTS.UI];
  const pr = { N: 0.85, L: scope === 'C' ? 0.68 : 0.62, H: scope === 'C' ? 0.5 : 0.27 }[m.PR as 'N' | 'L' | 'H'];
  const [c, i, a] = [m.C, m.I, m.A].map((x) => WEIGHTS.CIA[x as keyof typeof WEIGHTS.CIA]);
  if ([av, ac, ui, pr, c, i, a].some((x) => x === undefined) || (scope !== 'U' && scope !== 'C')) return undefined;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  return roundUp(Math.min(scope === 'U' ? impact + exploitability : 1.08 * (impact + exploitability), 10));
}

// ---------- the lookups (network, cached)

const CACHE_DAYS = 7;
interface Cache {
  [id: string]: { at: number; info: OsvInfo | null };
}

/**
 * Each advisory's record, from the cache when it's fresh, else from api.osv.dev (a few at a time). An ID OSV doesn't
 * know is cached as null; one that couldn't be fetched (offline, a timeout) is left out of the map and not cached.
 */
export async function lookupOsv(ids: string[], cacheFile: string, fetchImpl: typeof fetch = fetch): Promise<Map<string, OsvInfo | null>> {
  let cache: Cache = {};
  try {
    cache = JSON.parse(readFileSync(cacheFile, 'utf8')) as Cache;
  } catch {
    // no cache yet
  }
  const now = Date.now();
  const found = new Map<string, OsvInfo | null>();
  const todo: string[] = [];
  for (const id of [...new Set(ids)]) {
    const hit = cache[id];
    if (hit && now - hit.at < CACHE_DAYS * 86_400_000) found.set(id, hit.info);
    else todo.push(id);
  }
  const one = async (id: string) => {
    try {
      const r = await fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
        headers: { accept: 'application/json', 'user-agent': 'scanboard' },
        signal: AbortSignal.timeout(15_000),
      });
      if (r.status === 404) {
        cache[id] = { at: now, info: null };
        found.set(id, null);
        return;
      }
      if (!r.ok) return;
      const info = parseOsv((await r.json()) as OsvRecord);
      cache[id] = { at: now, info };
      found.set(id, info);
    } catch {
      // offline or slow: the finding goes without, and the next run tries again
    }
  };
  for (let i = 0; i < todo.length; i += 8) await Promise.all(todo.slice(i, i + 8).map(one));
  if (todo.length) {
    try {
      writeFileSync(cacheFile, JSON.stringify(cache, null, 2));
    } catch {
      // a cache that can't be written only costs the next run a few requests
    }
  }
  return found;
}
