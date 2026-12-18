/**
 * Runs compared, and what counts for the exit code. Pure functions, tested in test/changes.test.ts; run.mts reads and
 * writes the files.
 *
 * Two references, on purpose:
 *
 * - **The previous run** of each check (checks/<check>.known.json): the reports mark what's new since then and list
 *   what was fixed. Feedback only: it moves at every run.
 * - **The baseline** (<dataDir>/security/baseline.json), saved only with `--save-baseline`: with `--baseline`, the
 *   exit code counts only open findings missing from it. It moves only when someone accepts the current findings, so a
 *   pre-push hook can't be passed by running again (which "new since the previous run" would allow).
 *
 * Quality findings (isQuality) never count for the exit code, so the baseline doesn't keep them either.
 */
import { isAdvisory } from './exploit.mjs';
import {
  isSecurity,
  SEVERITIES,
  type Changes,
  type Check,
  type CheckResult,
  type FindingBrief,
  type KnownFindings,
  type SecurityFinding,
  type Severity,
} from './findings.mjs';

const brief = (f: SecurityFinding): FindingBrief => ({
  id: f.id,
  check: f.check,
  severity: f.severity,
  area: f.area,
  title: f.title,
  location: f.location,
  ...(f.cwe ? { cwe: f.cwe } : {}),
  ...(f.quality ? { quality: true } : {}),
  ...(f.licence ? { licence: true } : {}),
});

/** A check that ran to the end: clean or with findings (a partial result included: it carries a reason). */
const succeeded = (r: CheckResult | undefined): r is CheckResult => !!r && (r.status === 'clean' || r.status === 'findings');

/**
 * What a check knew before its first compared run: its last result, if that one was complete. Lets the first run after
 * an upgrade already tell what's new.
 */
export function knownFromResult(r: CheckResult | undefined): KnownFindings | undefined {
  if (!succeeded(r) || r.reason) return undefined;
  return { ranAt: r.ranAt, commit: r.commit, dirty: r.dirty, findings: r.findings.map(brief) };
}

/**
 * A new result against what the check knew. A failed or skipped run compares nothing and changes nothing. A partial
 * run (one project not audited) can tell what's new but not what's fixed, since the missing project's findings are
 * missing too; what it knows next is everything known so far plus its own, so those findings don't come back as new.
 */
export function compareRuns(known: KnownFindings | undefined, result: CheckResult): { changes?: Changes; known?: KnownFindings } {
  if (!succeeded(result)) return { known };
  const now = result.findings.map(brief);
  const partial = !!result.reason;
  const ids = new Set(now.map((f) => f.id));
  const before = new Set((known?.findings ?? []).map((f) => f.id));
  const changes: Changes | undefined = known && {
    since: { ranAt: known.ranAt, commit: known.commit, dirty: known.dirty },
    new: now.filter((f) => !before.has(f.id)).map((f) => f.id),
    fixed: partial ? undefined : known.findings.filter((f) => !ids.has(f.id)),
  };
  const findings = partial && known ? [...known.findings.filter((f) => !ids.has(f.id)), ...now] : now;
  return { changes, known: { ranAt: result.ranAt, commit: result.commit, dirty: result.dirty, findings } };
}

// ---------- the baseline

export interface Baseline {
  savedAt: string;
  commit?: string;
  dirty?: boolean;
  /** per check: every finding it had when saved, open or suppressed */
  checks: Partial<Record<Check, { ranAt: number; ids: string[] }>>;
}

/**
 * The baseline with the current findings of each security check that ran to the end; the others keep their entry. A partial
 * result adds its findings to the check's entry instead of replacing it (the missing project's stay accepted).
 */
export function saveBaseline(
  previous: Baseline | undefined,
  results: Partial<Record<Check, CheckResult>>,
  at: { savedAt: string; commit?: string; dirty?: boolean },
): { baseline: Baseline; saved: Check[] } {
  const checks = { ...previous?.checks };
  const saved: Check[] = [];
  for (const r of Object.values(results)) {
    if (!succeeded(r)) continue;
    // security findings only: not a quality check's others, not audit's licences
    const ids = r.findings.filter(isSecurity).map((f) => f.id);
    checks[r.check] = { ranAt: r.ranAt, ids: r.reason ? [...new Set([...(checks[r.check]?.ids ?? []), ...ids])] : ids };
    saved.push(r.check);
  }
  return { baseline: { ...at, checks }, saved };
}

// ---------- the exit code

export interface ExitRule {
  /** the lowest severity that counts (note: every open finding); none: no finding counts for its severity */
  failOn?: Severity;
  /** the findings known to be exploited (in CISA's KEV catalogue) count, whatever their severity */
  exploited?: boolean;
  /** with --baseline: the saved one, or an empty one when there's none yet (then every open finding counts) */
  baseline?: Baseline;
}

/** A security finding the baseline doesn't have: what the exit code can count at all. */
const eligible = (f: SecurityFinding, rule: ExitRule) =>
  isSecurity(f) && (!rule.baseline || !rule.baseline.checks[f.check]?.ids.includes(f.id));

const bySeverity = (f: SecurityFinding, rule: ExitRule) =>
  !!rule.failOn && SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(rule.failOn);

/**
 * The open findings that make the exit code 1: security ones only, not in the baseline, and at or above --fail-on's
 * severity or, with "exploited", known to be exploited.
 */
export function countedForExit(open: SecurityFinding[], rule: ExitRule): SecurityFinding[] {
  return open.filter((f) => eligible(f, rule) && (bySeverity(f, rule) || (!!rule.exploited && !!f.kev)));
}

/**
 * With "exploited": the open vulnerabilities that might count but can't be told, as their check didn't read KEV when
 * it ran (`kevChecked` not true: the catalogue unreachable, or a result from a version without it). Not the ones that count
 * anyway, for their severity. A gate that can't tell must not pass: the exit code is 2.
 */
export function notCheckedForKev(
  open: SecurityFinding[],
  rule: ExitRule,
  results: Partial<Record<Check, Pick<CheckResult, 'kevChecked'>>>,
): SecurityFinding[] {
  if (!rule.exploited) return [];
  return open.filter((f) => eligible(f, rule) && isAdvisory(f) && !f.kev && !bySeverity(f, rule) && results[f.check]?.kevChecked !== true);
}
