/**
 * The common shape of a security finding, whichever check reported it, and everything `scanboard` (src/run.mts) does
 * with findings that doesn't touch the outside world: converting each tool's output,
 * giving every finding a stable ID, applying suppressions, and rendering the Markdown report (the HTML one: report-html.mts). Kept free of side effects
 * so it can be tested on sample tool output (test/findings.test.ts).
 *
 * Never put a secret value in a finding: gitleaks findings carry the rule, the place and the fingerprint only.
 */
import { createHash } from 'node:crypto';
import type { Finding as CodeqlFinding } from './codeql-report.mjs';
import { ALL_CHECKS, DEFAULTS, type ScanboardConfig } from './config.mjs';
import { compareVersions, lowestAbove, osvFixed, osvSeverity, type OsvInfo } from './osv.mjs';
import {
  abandonedPackages,
  composerAdvisories,
  fixedFromConstraint,
  ghsaOf,
  plainVersion,
  type ComposerAuditReport,
  type LockedPackage,
} from './composer.mjs';
import type { DotnetVulnerability } from './dotnet.mjs';
import { judge, matchesAny, type LicencePolicy, type PackageLicence } from './licences.mjs';
import { parseRange, satisfies, versionParts, type EolHit, type EolRelease } from './eol.mjs';
import { exploitText, withCve, type Epss, type Kev } from './exploit.mjs';
import {
  coverageText,
  type CoverageReport,
  type SonarFileMeasure,
  type SonarMeasures,
  type SonarqubeResults,
} from './sonarqube-server.mjs';
import { trivyMisconfigurations, trivySourcePackage, trivyVulnerabilities, type TrivyReport } from './trivy.mjs';
import { directDependents, fixedFromRange, installedVersions, type NpmAdvisory, type NpmAuditReport, type PackageLock } from './npm.mjs';
import { isAtOrAbove, type Found, type Vulnerability } from './libraries.mjs';
import type { PostureProblem, PostureRule } from './posture.mjs';
import { cweIds } from './owasp.mjs';
import { normalizeName, type PipAuditReport } from './python.mjs';
import { byCodeUnit } from './text.mjs';

export const CHECKS = ALL_CHECKS;
export type Check = (typeof CHECKS)[number];

/**
 * A quality finding (`quality`, set by its converter: SonarQube's maintainability and reliability issues, CodeQL's
 * code-quality rules) gets an ID, suppressions, new and fixed like the others, but stays out of the exit code
 * (`--fail-on`, `--baseline`), the severity tiles and the open findings: the reports give the quality findings a "Code
 * quality" section, findings.json a `quality` list, the SARIF file a run per check.
 */
export const isQuality = (f: { quality?: boolean }) => f.quality === true;

/**
 * A licence finding (`licence`: a production dependency whose licence the policy in "licences" denies, or whose
 * licence is unknown; part of audit) is kept apart as a quality one is: out of the exit code, the baseline, the
 * security tiles, OWASP and the VDR; the reports give it a "Licences" section, findings.json a `licences` list.
 */
export const isLicence = (f: { licence?: boolean }) => f.licence === true;
/** A security finding: neither a quality one nor a licence one. */
export const isSecurity = (f: { quality?: boolean; licence?: boolean }) => !isQuality(f) && !isLicence(f);

/** The checks that measure code quality besides finding issues: their measures head the Code quality section. */
export const QUALITY_CHECKS: readonly Check[] = ['sonarqube'];
export const isQualityCheck = (c: Check) => QUALITY_CHECKS.includes(c);

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'note'] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Where the finding lives: decides who is exposed, and so how urgent the same severity is. */
export type Area =
  | 'app' // src/: runs in the server or the browser
  | 'scripts' // scripts/: CLI tools run by hand
  | 'tests' // test/
  | 'config' // anything else in the repository
  | 'prod-dependency'
  | 'dev-dependency'
  | 'image' // the Docker image
  | 'git-history';

export interface SecurityFinding {
  /** stable across runs while the finding is the same: `<check>-<8 hex>` (what suppressions and commits refer to) */
  id: string;
  check: Check;
  severity: Severity;
  /** CVSS-like 0–10 score, when the tool gives one */
  score?: number;
  area: Area;
  /** the tool's rule or advisory: js/xss, GHSA-…, CVE-…, a gitleaks rule */
  rule: string;
  title: string;
  /** file:line, package@version, or a path inside the image */
  location: string;
  file?: string;
  line?: number;
  /**
   * `purl`: the package URL the tool gave (an image's packages: their distribution and architecture with it).
   * `paths`: where in the image a language package was found, every copy (its package.json, METADATA…, without a
   * leading /): what tells the copy a base image ships (`usr/local/lib/node_modules/npm/…`) from the app's.
   */
  package?: { name: string; version: string; ecosystem: string; fixedIn?: string; via?: string[]; purl?: string; paths?: string[] };
  /** what to do about it, in one or two sentences */
  fix: string;
  /** a fix exists that doesn't need a code change of ours (a version bump, a base image refresh) */
  fixable?: boolean;
  /** a secret that left its env file: removing it isn't enough, the key must be rotated by its owner */
  rotate?: boolean;
  url?: string;
  details?: string;
  /** the weaknesses the tool names, "CWE-79" (owasp.mts maps them to an OWASP Top 10 category) */
  cwe?: string[];
  /** the CVEs a vulnerability in a package is known by: what KEV and EPSS go by (exploit.mts) */
  cve?: string[];
  /** in CISA's catalogue of Known Exploited Vulnerabilities: attackers use it now, whatever its severity */
  kev?: Kev;
  /** FIRST's EPSS for its CVE (the highest of several): the probability of exploitation in the next 30 days */
  epss?: Epss;
  /** about code quality (maintainability, reliability), not security: on the quality side, never counted for the exit code */
  quality?: boolean;
  /** about a dependency's licence, against the policy in "licences" (isLicence): never counted for the exit code */
  licence?: boolean;
}

/** One check's outcome, stored per check so a later run of another check doesn't erase it. */
export interface CheckResult {
  check: Check;
  status: 'clean' | 'findings' | 'skipped' | 'error';
  /** why it was skipped or failed */
  reason?: string;
  /** what was scanned, in words */
  target: string;
  ranAt: number;
  commit?: string;
  dirty?: boolean;
  ms: number;
  tool?: string;
  /** the tool's own report, relative to the repository root */
  report?: string;
  findings: SecurityFinding[];
  /**
   * With vulnerabilities among the findings: whether CISA's KEV catalogue was asked about each of them when the check
   * ran (src/exploit.mts). False: it wasn't read, so a finding without `kev` isn't known not to be exploited.
   */
  kevChecked?: boolean;
  /** compared with what this check found before (src/changes.mts); none on its first run or when it failed */
  changes?: Changes;
  /** what a quality check measured: the measures, the most complex and the most duplicated files */
  quality?: QualityMeasures;
}

export type QualityMeasures = Pick<SonarqubeResults, 'measures' | 'mostComplex' | 'mostDuplicated' | 'coverageReports'>;

/** What a finding was, kept to tell later runs what was fixed. */
export type FindingBrief = Pick<SecurityFinding, 'id' | 'check' | 'severity' | 'area' | 'title' | 'location' | 'cwe' | 'quality'>;

/** A check's findings at a run: the previous one, compared with the next (checks/<check>.known.json). */
export interface KnownFindings {
  ranAt: number;
  commit?: string;
  dirty?: boolean;
  findings: FindingBrief[];
}

/** New and fixed findings, compared with the check's previous successful run. */
export interface Changes {
  since: { ranAt: number; commit?: string; dirty?: boolean };
  /** IDs found now and not then */
  new: string[];
  /** found then and not now; undefined when this run was partial (a project not audited), so nothing can be called fixed */
  fixed?: FindingBrief[];
}

export interface Suppression {
  id: string;
  /** why this is acceptable: required, at least a sentence */
  reason: string;
  /** ISO date; after it, the suppression no longer applies */
  expires?: string;
}

export const MIN_REASON = 20;

/**
 * A finding handed to a person, in "escalations": what only they can do or decide (rotate a key, accept a risk, plan an
 * upgrade). It stays open (or suppressed): the entry keeps the pending action on the board after the session that
 * escalated it.
 */
export interface Escalation {
  id: string;
  /** what the person must do or decide */
  action: string;
  /** who: a person, a team or a role */
  owner?: string;
  /** YYYY-MM-DD: when it was escalated */
  since: string;
}

export const MIN_ACTION = 10;

const hash = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 8);
export const idOf = (check: Check, key: string) => `${check}-${hash(`${check}\0${key}`)}`;

/** `cwe` when the tool names any: a finding without one has no empty list. */
const withCwe = (raw: (string | undefined)[] | string | undefined): { cwe?: string[] } => {
  const cwe = cweIds(raw);
  return cwe.length ? { cwe } : {};
};

/** The list in groups of the same key, each group and its members in first-seen order. */
function groupsOf<T>(list: T[], key: (x: T) => string): T[][] {
  const groups = new Map<string, T[]>();
  for (const x of list) {
    const k = key(x);
    const g = groups.get(k);
    if (g) g.push(x);
    else groups.set(k, [x]);
  }
  return [...groups.values()];
}

/** The most severe of several (SEVERITIES runs from critical down). */
const mostSevere = (list: Severity[]): Severity => SEVERITIES.find((s) => list.includes(s)) ?? 'medium';

/** The highest score, if any has one. */
const highest = (scores: (number | undefined)[]) => Math.max(0, ...scores.map((s) => s ?? 0)) || undefined;

/**
 * An advisory's vulnerable ranges on one package, as one range: the registry has an entry (a number of its own) per
 * range of one GHSA, "<6.0.7" and ">=7.0.0 <7.1.0" → "<6.0.7 || >=7.0.0 <7.1.0".
 */
const anyRange = (ranges: (string | undefined)[]) => [...new Set(ranges.filter((r): r is string => !!r))].join(' || ') || undefined;

export type Areas = ScanboardConfig['areas'];

/** Test files by name, wherever they are: *.test.ts, *.spec.js…; test_*.py, *_test.py, conftest.py. */
const TEST_FILE = /\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)(test_[^/]*|[^/]*_test|conftest)\.py$/;

/**
 * By path prefix, from the project's config (an exact file name counts too); tests also by file name. `./` in
 * areas.app takes whatever no other prefix matched (a python or dotnet project at the root), but not .github/: CI
 * workflows and the repository's settings are configuration, whatever the project.
 */
export function areaOfFile(file: string, areas: Areas = DEFAULTS.areas): Area {
  const f = file.replace(/\\/g, '/');
  const under = (prefixes: string[]) => prefixes.some((p) => p !== './' && (p.endsWith('/') ? f.startsWith(p) : f === p));
  if (under(areas.tests) || TEST_FILE.test(f)) return 'tests';
  if (under(areas.app)) return 'app';
  if (under(areas.scripts)) return 'scripts';
  if (areas.app.includes('./') && !f.startsWith('.github/')) return 'app';
  return 'config';
}

/** GitHub's buckets for a 0–10 security-severity score. */
export function severityOfScore(score: number): Severity {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return score > 0 ? 'low' : 'note';
}

// ---------- CodeQL (the findings loadFindings() reads from results.sarif)

/** The help folder of each language, from the prefix of its rule IDs (js/xss, py/sql-injection, cs/…). */
const CODEQL_HELP_LANGUAGE: Record<string, string> = { js: 'javascript', py: 'python', cs: 'csharp' };
export const codeqlHelp = (rule: string) =>
  `https://codeql.github.com/codeql-query-help/${CODEQL_HELP_LANGUAGE[rule.split('/')[0]] ?? 'javascript'}/${rule.replace(/\//g, '-')}/`;

export function fromCodeql(findings: CodeqlFinding[], areas?: Areas): SecurityFinding[] {
  return findings.map((f) => {
    const file = f.loc?.file;
    const message = f.message.map((p) => p.text).join('');
    // the line-content hash survives edits elsewhere in the file; without it, fall back to the line number
    const key = `${f.ruleId}\0${file ?? ''}\0${f.fingerprint ?? f.loc?.line ?? ''}`;
    return {
      id: idOf('codeql', key),
      check: 'codeql',
      severity: f.severity,
      score: f.score,
      area: file ? areaOfFile(file, areas) : 'config',
      rule: f.ruleId,
      title: f.ruleName,
      location: file ? `${file}${f.loc?.line ? `:${f.loc.line}` : ''}` : '(no location)',
      file,
      line: f.loc?.line,
      fix: f.quality
        ? `Change the code as the rule's help explains. A finding you accept is suppressed with a reason in "suppressions" in scanboard.json.`
        : `Fix the code (see the rule's help for the safe pattern). A false positive is suppressed with a reason, never by weakening the check.`,
      url: codeqlHelp(f.ruleId),
      ...withCwe(f.cwes),
      ...(f.quality ? { quality: true } : {}),
      details: [message, f.cwes.length ? f.cwes.join(', ') : '', f.flow.length ? `data flow: ${f.flow.length} steps` : '']
        .filter(Boolean)
        .join(' · '),
    };
  });
}

// ---------- Semgrep (the results.json scripts/semgrep.mts writes)

export interface SemgrepResults {
  semgrep: string;
  configs: string[];
  signedIn: boolean;
  scanned: number;
  /** registry rules that couldn't run: they need the paid Pro engine */
  proOnlyRules: string[];
  /** files Semgrep couldn't fully analyze (parse errors, timeouts) */
  errorFiles: number;
  results: {
    rule: string;
    /** Semgrep's: ERROR / WARNING / INFO, or CRITICAL / HIGH / MEDIUM / LOW */
    severity: string;
    title?: string;
    message: string;
    file: string;
    line: number;
    /** hash of the rule, the file and the matched code (never the code: a secrets rule's match is the secret) */
    key: string;
    cwe: string[];
    owasp: string[];
    confidence?: string;
    likelihood?: string;
    impact?: string;
    url?: string;
    autofix: boolean;
  }[];
}

const SEMGREP_SEVERITY: Record<string, Severity> = {
  CRITICAL: 'critical',
  ERROR: 'high',
  HIGH: 'high',
  WARNING: 'medium',
  MEDIUM: 'medium',
  LOW: 'low',
  INFO: 'note',
};

/** The first sentence, short enough for a table cell. */
const firstSentence = (s: string) => {
  const first = s.split(/(?<=\.)\s/)[0].trim();
  return first.length > 120 ? `${first.slice(0, 119)}…` : first;
};

export function fromSemgrep(r: SemgrepResults, areas?: Areas): SecurityFinding[] {
  const seen = new Map<string, number>();
  return r.results.map((x) => {
    // the same code matched twice in one file by one rule: told apart by their order
    const n = (seen.get(x.key) ?? 0) + 1;
    seen.set(x.key, n);
    return {
      id: idOf('semgrep', n > 1 ? `${x.key}\0${n}` : x.key),
      check: 'semgrep',
      severity: SEMGREP_SEVERITY[x.severity.toUpperCase()] ?? 'medium',
      area: areaOfFile(x.file, areas),
      rule: x.rule,
      title: x.title ?? firstSentence(x.message),
      location: `${x.file}:${x.line}`,
      file: x.file,
      line: x.line,
      fix: `${x.autofix ? 'Semgrep has an autofix for it (see the rule). ' : ''}Fix the code as the rule explains. A false positive is suppressed with a reason in "suppressions" in scanboard.json, not with a nosemgrep comment.`,
      url: x.url,
      ...withCwe(x.cwe),
      details: [
        x.message,
        [...x.cwe, ...x.owasp].join(', '),
        [x.confidence && `confidence ${x.confidence}`, x.likelihood && `likelihood ${x.likelihood}`, x.impact && `impact ${x.impact}`]
          .filter(Boolean)
          .join(', '),
      ]
        .filter(Boolean)
        .join(' · '),
    };
  });
}

// ---------- SonarQube (the results.json sonarqube.mts writes): code quality, and the security issues it finds

/** SonarQube's impact severities (MQR mode), as scanboard's. */
const SONAR_SEVERITY: Record<string, Severity> = { BLOCKER: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'note' };

/** SonarQube's rule repositories, as rules.sonarsource.com names their languages. */
const SONAR_RULE_LANGUAGE: Record<string, string> = {
  typescript: 'typescript',
  javascript: 'javascript',
  python: 'python',
  ipython: 'python',
  php: 'php',
  css: 'css',
  Web: 'html',
  docker: 'docker',
  kubernetes: 'kubernetes',
  terraform: 'terraform',
  cloudformation: 'cloudformation',
  azureresourcemanager: 'azureresourcemanager',
  csharpsquid: 'csharp',
  vbnet: 'vbnet',
  java: 'java',
  kotlin: 'kotlin',
  go: 'go',
  xml: 'xml',
  text: 'text',
  secrets: 'secrets',
};

/** The rule's page: typescript:S2871 is https://rules.sonarsource.com/typescript/RSPEC-2871/. */
export function sonarRuleUrl(rule: string): string | undefined {
  const m = /^([\w-]+):S(\d+)$/.exec(rule);
  const language = m && SONAR_RULE_LANGUAGE[m[1]];
  return language ? `https://rules.sonarsource.com/${language}/RSPEC-${m[2]}/` : undefined;
}

/**
 * One finding per issue. One with a security impact is a security finding (`security`), its severity the highest of
 * its security impacts: SonarQube finds some that CodeQL and Semgrep don't. The others are quality findings, their
 * severity the highest of their impacts. ID: from the rule, the
 * file and the code it points at (code-key.mts), as Semgrep's: stable while that code is, whatever moves around it.
 */
export function fromSonarqube(r: SonarqubeResults, areas?: Areas): SecurityFinding[] {
  const seen = new Map<string, number>();
  return r.issues.map((x) => {
    // the same code flagged twice in one file by one rule: told apart by their order
    const n = (seen.get(x.key) ?? 0) + 1;
    seen.set(x.key, n);
    const security = x.impacts.filter((i) => i.quality === 'SECURITY');
    const judged = security.length ? security : x.impacts;
    const severity = SEVERITIES.find((s) => judged.some((i) => SONAR_SEVERITY[i.severity] === s)) ?? (judged.length ? 'medium' : 'note');
    const impacts = x.impacts.map((i) => `${i.quality.toLowerCase()} ${i.severity.toLowerCase()}`).join(', ');
    return {
      id: idOf('sonarqube', n > 1 ? `${x.key}\0${n}` : x.key),
      check: 'sonarqube',
      severity,
      area: x.file ? areaOfFile(x.file, areas) : 'config',
      rule: x.rule,
      title: x.ruleName ?? firstSentence(x.message),
      location: x.file ? `${x.file}${x.line ? `:${x.line}` : ''}` : 'the project as a whole',
      ...(x.file ? { file: x.file } : {}),
      ...(x.line ? { line: x.line } : {}),
      fix: `Change the code as the rule explains${x.effort ? ` (SonarQube estimates ${x.effort})` : ''}. An issue you accept is suppressed with a reason in "suppressions" in scanboard.json, not with a NOSONAR comment.`,
      url: sonarRuleUrl(x.rule),
      details: [x.message, impacts].filter(Boolean).join(' · '),
      ...(security.length ? {} : { quality: true }),
    };
  });
}

// ---------- gitleaks (the results.json scripts/gitleaks.mts writes)

export interface GitleaksResults {
  gitleaks: string;
  scans: {
    scan: 'history' | 'tree' | 'image';
    /** the image an image scan read (one scan per image) */
    image?: string;
    target: string;
    skipped?: string;
    ms: number;
    leaks?: { rule: string; description: string; own: boolean; file: string; line: number; commit?: string; fingerprint: string }[];
  }[];
}

export function fromGitleaks(r: GitleaksResults, areas?: Areas): SecurityFinding[] {
  return r.scans.flatMap((s) =>
    (s.leaks ?? []).map((l): SecurityFinding => {
      // a copy in the working tree that was never committed or shipped can simply be deleted
      const exposed = s.scan !== 'tree';
      const where = `${l.file}:${l.line}${l.commit ? ` @ ${l.commit.slice(0, 8)}` : ''}`;
      return {
        id: idOf('secrets', l.fingerprint),
        check: 'secrets',
        severity: l.own ? 'critical' : 'high',
        area: s.scan === 'history' ? 'git-history' : s.scan === 'image' ? 'image' : areaOfFile(l.file, areas),
        rule: l.rule,
        title: l.own ? `Own secret outside its env file: ${l.description}` : `Possible secret: ${l.description}`,
        location: s.scan === 'image' ? `${s.image}:${where}` : where,
        file: s.scan === 'tree' ? l.file : undefined,
        line: s.scan === 'tree' ? l.line : undefined,
        rotate: l.own && exposed,
        fix: l.own
          ? exposed
            ? `Remove the copy, and ask the key's owner to rotate it: it was ${s.scan === 'history' ? 'committed' : 'shipped in the image'}, so removing it doesn't undo the exposure. Never paste the value anywhere. Then put the new key in ${l.description.replace(/^.* from /, '')}: scanboard searches for the values the env files hold now, so this finding closes once the leaked one is no longer there${s.scan === 'history' ? '; rewriting the history is not needed once the old key is revoked' : ''}.`
            : 'Delete this copy (it was never committed): the key belongs only in its env file.'
          : `Check it. A real secret: remove it and rotate it. A false positive: add the fingerprint to .gitleaksignore.`,
        details: `gitleaks fingerprint ${l.fingerprint}`,
        cwe: ['CWE-798'], // use of hard-coded credentials
      };
    }),
  );
}

// ---------- pnpm audit --json (npm 6's report format)

export interface AuditAdvisory {
  id: number;
  module_name: string;
  severity: 'info' | 'low' | 'moderate' | 'high' | 'critical';
  title: string;
  url?: string;
  github_advisory_id?: string;
  cves?: string[];
  vulnerable_versions?: string;
  patched_versions?: string;
  recommendation?: string;
  cvss?: { score?: number };
  /** "CWE-1321", or a list of them */
  cwe?: string | string[];
  findings?: { version: string; paths: string[] }[];
}
export interface AuditReport {
  advisories?: Record<string, AuditAdvisory>;
}

const AUDIT_SEVERITY: Record<AuditAdvisory['severity'], Severity> = {
  critical: 'critical',
  high: 'high',
  moderate: 'medium',
  low: 'low',
  info: 'note',
};

/** How a transitive package is forced to a fixed version, per package manager. */
const OVERRIDE: Record<'pnpm' | 'yarn' | 'bun', (name: string, version: string) => string> = {
  pnpm: (name, version) => `add an override "${name}": "${version}" in pnpm-workspace.yaml`,
  yarn: (name, version) => `add a resolution "${name}": "${version}" in package.json's "resolutions"`,
  bun: (name, version) => `add an override "${name}": "${version}" in package.json's "overrides"`,
};

/**
 * One vulnerable range of an advisory on a package (the registry has an entry per range of a GHSA): the installed
 * versions in it, the first release out of it (a plain version), and the project's dependencies that pull those in.
 */
interface RangeFix {
  range?: string;
  versions: string[];
  fixed?: string;
  via?: string[];
}

/** "6.0.6 or later for 6.0.5 (via npm-run-all), 7.0.5 or later for 7.0.3 (via cross-env)" */
const perRange = (ranges: RangeFix[]) =>
  ranges
    .map(
      (r) =>
        `${r.fixed ? `${r.fixed} or later` : 'no fixed version yet'} for ${r.versions.join(', ') || r.range}${r.via?.length ? ` (via ${r.via.join(', ')})` : ''}`,
    )
    .join(', ');

/**
 * How copies in several ranges are each kept on their own line when the dependents have no fixed release: one
 * override can't, it would move every copy to one version (a major upgrade for some).
 */
const RANGE_OVERRIDES: Record<'pnpm' | 'yarn' | 'bun' | 'npm', (name: string, ranges: RangeFix[]) => string> = {
  // the selector pnpm audit --fix writes itself: the package at the vulnerable range
  pnpm: (name, ranges) =>
    `add an override per range in pnpm-workspace.yaml, each keeping its major version: ${ranges
      .filter((r) => r.fixed && r.range)
      .map((r) => `"${name}@${r.range}": "^${r.fixed}"`)
      .join(', ')}`,
  yarn: (name) =>
    `add a resolution per range a dependent asks for, each keeping its major version ("${name}@npm:<that range>": "^<its fix>", yarn 2 and later; yarn why ${name} shows the ranges)`,
  bun: (name, ranges) =>
    `bun's overrides set one version for every copy, so override "${name}": "^${ranges.findLast((r) => r.fixed)?.fixed}" only if every dependent works with that major version`,
  npm: (name) =>
    `add an override under each dependent in package.json's "overrides" ("<dependent>": { "${name}": "^<its fix>" }; npm ls ${name} shows which has which)`,
};

/** The advice for copies in several ranges: each to its own fix, by upgrading what pulls it in, else an override per range. */
function rangesFix(name: string, ranges: RangeFix[], isDirect: boolean, via: string[], manager: keyof typeof RANGE_OVERRIDES): string {
  if (!ranges.some((r) => r.fixed))
    return `No patched version yet: check whether the vulnerable code is reachable here, or replace ${name}.`;
  if (!via.length) return `Upgrade ${name}: ${perRange(ranges)}. Then run the tests.`;
  return `Upgrade ${isDirect ? `${name} where you depend on it, and ` : ''}the dependencies that pull it in to releases with a fixed ${name}: ${perRange(ranges)}. If there are none yet, ${RANGE_OVERRIDES[manager](name, ranges)}. Then run the tests.`;
}

/** The plain version a patched range starts at: ">=6.0.6" → "6.0.6"; none for anything else. */
const startOf = (patched: string | undefined) => /^>=\s*v?(\d[\w.+-]*)$/.exec(patched?.trim() ?? '')?.[1];

/**
 * `prodIds`: the advisories `pnpm audit --prod` also reports; the others reach only dev dependencies. Yarn 1 to 3
 * report the same way (src/yarn.mts): `manager` says which one, for the fix.
 */
export function fromAudit(report: AuditReport, prodIds: Set<string>, manager: 'pnpm' | 'yarn' = 'pnpm'): SecurityFinding[] {
  const advisoryOf = (a: AuditAdvisory) => a.github_advisory_id ?? `npm-${a.id}`;
  const patchedOf = (a: AuditAdvisory) => (a.patched_versions && a.patched_versions !== '<0.0.0' ? a.patched_versions : undefined);
  // ". > next > postcss" (pnpm 9, yarn) or ".>next>postcss" (pnpm 10): the direct dependency is the second segment
  const parts = (paths: string[]) => paths.map((p) => p.split(/\s*>\s*/));
  // the project's own dependencies that pull it in: not itself (as npm's and the bulk reports')
  const viaOf = (paths: string[]) => [...new Set(parts(paths).flatMap((p) => (p.length > 2 ? [p[1]] : [])))];
  // one entry per vulnerable range of a GHSA (cross-spawn's <6.0.7 and >=7.0.0 <7.1.0): one finding of them all
  return groupsOf(Object.values(report.advisories ?? {}), (a) => `${advisoryOf(a)}\0${a.module_name}`).map((group) => {
    const [a] = group;
    const found = group.flatMap((g) => g.findings ?? []);
    const versions = [...new Set(found.map((f) => f.version))].sort(compareVersions);
    const paths = [...new Set(found.flatMap((f) => f.paths))];
    const isDirect = parts(paths).some((p) => p.length === 2);
    const via = viaOf(paths);
    const vulnerable = anyRange(group.map((g) => g.vulnerable_versions));
    // several ranges: each copy to the fix of its own range, by what pulls it in
    const ranges: RangeFix[] = group
      .map((g) => {
        const own = [...new Set((g.findings ?? []).map((f) => f.version))].sort(compareVersions);
        const patched = patchedOf(g);
        const fixed = patched && (startOf(patched) ?? fixedFromRange(g.vulnerable_versions, own));
        return { range: g.vulnerable_versions, versions: own, fixed, via: viaOf((g.findings ?? []).flatMap((f) => f.paths)) };
      })
      .sort((x, y) => compareVersions(x.versions[0] ?? '', y.versions[0] ?? ''));
    const several = ranges.length > 1;
    const patched = !several ? patchedOf(a) : ranges.every((r) => r.fixed) ? ranges.map((r) => r.fixed).join(', ') : undefined;
    const advisory = advisoryOf(a);
    const cves = [...new Set(group.flatMap((g) => g.cves ?? []))];
    return {
      id: idOf('audit', `${advisory}\0${a.module_name}`),
      check: 'audit',
      severity: mostSevere(group.map((g) => AUDIT_SEVERITY[g.severity] ?? 'medium')),
      score: highest(group.map((g) => g.cvss?.score)),
      area: group.some((g) => prodIds.has(String(g.id))) ? 'prod-dependency' : 'dev-dependency',
      rule: advisory,
      title: a.title,
      location: `${a.module_name}@${versions.join(', ') || '?'}`,
      package: { name: a.module_name, version: versions.join(', '), ecosystem: 'npm', fixedIn: patched, via },
      fixable: !!patched,
      fix: several
        ? rangesFix(a.module_name, ranges, isDirect, via, manager)
        : !patched
          ? `No patched version yet: check whether the vulnerable code is reachable here, or replace ${a.module_name}.`
          : !via.length
            ? `Upgrade ${a.module_name} to ${patched}.`
            : `${isDirect ? `Upgrade ${a.module_name} to ${patched}, and the` : 'Upgrade the'} dependency that pulls it in (${via.join(', ')}) to a release with ${a.module_name} ${patched}; if there's none yet, ${OVERRIDE[manager](a.module_name, patched)} and run the tests.`,
      url: a.url,
      ...withCwe(group.flatMap((g) => [g.cwe ?? []].flat())),
      ...withCve(cves),
      details: [cves.join(', '), vulnerable ? `vulnerable: ${vulnerable}` : '', paths.slice(0, 3).join(' · ')].filter(Boolean).join(' · '),
    };
  });
}

// ---------- the registry's bulk advisories: yarn 4 (src/yarn.mts), bun (src/bun.mts)

/** One advisory on one package, with what the lockfile says about it. */
export interface BulkAdvisory {
  name: string;
  /** the registry's advisory number */
  id: number | string;
  url?: string;
  title: string;
  severity: string;
  /** the vulnerable versions */
  range?: string;
  cvss?: number;
  cwe?: string[];
  /** the installed versions it affects */
  versions: string[];
  /** the packages (and workspaces) that depend on it directly */
  dependents: string[];
}

/** Bulk advisories as the same advisory and package's finding through npm or pnpm. */
export const bulkKey = (a: Pick<BulkAdvisory, 'url' | 'id' | 'name'>) =>
  `${/GHSA-[\w-]+$/.exec(a.url ?? '')?.[0] ?? `npm-${a.id}`}\0${a.name}`;

/**
 * Findings from yarn 4's or bun's report: one per advisory and package, with the same ID as npm's and pnpm's.
 * `prodKeys`: the bulkKey of each advisory the production run also reports. `direct`: the workspaces' own
 * dependencies; `parents`: package → those that depend on it (from the lockfile), to name the direct dependencies
 * that pull a package in.
 */
export function fromBulkAudit(
  advisories: BulkAdvisory[],
  prodKeys: Set<string>,
  graph: { direct: Set<string>; parents: Map<string, Set<string>> },
  manager: 'yarn' | 'bun',
): SecurityFinding[] {
  // one line per vulnerable range of a GHSA, each with the versions in that range: one finding of them all
  return groupsOf(advisories, bulkKey).map((group) => {
    const [a] = group;
    const key = bulkKey(a);
    const advisory = key.split('\0')[0];
    const versions = [...new Set(group.flatMap((g) => g.versions))].sort(compareVersions);
    const range = anyRange(group.map((g) => g.range));
    const patched = fixedFromRange(range, versions);
    // "<=4.17.23": the last vulnerable release, not the first fixed one
    const after = patched ? undefined : /<=\s*v?(\d[\w.+-]*)\s*$/.exec(range?.split('||').at(-1) ?? '')?.[1];
    const target = patched ? `${patched} or later` : after ? `a release after ${after}` : undefined;
    const isDirect = graph.direct.has(a.name);
    const via = directVia(
      a.name,
      group.flatMap((g) => g.dependents),
      graph,
    );
    const cwe = [...new Set(group.flatMap((g) => g.cwe ?? []))];
    // several ranges: each copy to the fix of its own range, by what pulls it in
    const ranges: RangeFix[] = group
      .map((g) => {
        const own = [...new Set(g.versions)].sort(compareVersions);
        return { range: g.range, versions: own, fixed: fixedFromRange(g.range, own), via: directVia(a.name, g.dependents, graph) };
      })
      .sort((x, y) => compareVersions(x.versions[0] ?? '', y.versions[0] ?? ''));
    const several = ranges.length > 1;
    const fixedIn = several
      ? ranges.every((r) => r.fixed)
        ? ranges.map((r) => r.fixed).join(', ')
        : undefined
      : (patched ?? (after && `>${after}`));
    return {
      id: idOf('audit', key),
      check: 'audit',
      severity: mostSevere(group.map((g) => AUDIT_SEVERITY[g.severity.toLowerCase() as AuditAdvisory['severity']] ?? 'medium')),
      score: highest(group.map((g) => g.cvss)),
      area: prodKeys.has(key) ? 'prod-dependency' : 'dev-dependency',
      rule: advisory,
      title: a.title,
      location: `${a.name}@${versions.join(', ') || '?'}`,
      package: { name: a.name, version: versions.join(', '), ecosystem: 'npm', fixedIn, via },
      fixable: several ? !!fixedIn : !!target,
      fix: several
        ? rangesFix(a.name, ranges, isDirect, via, manager)
        : !target
          ? `No patched version yet: check whether the vulnerable code is reachable here, or replace ${a.name}.`
          : isDirect
            ? `Upgrade ${a.name} to ${target}, then run the tests.`
            : `Upgrade the dependency that pulls it in (${via.join(', ') || `${manager} why ${a.name}`}) to a release with ${a.name} ${target}; if there's none yet, ${OVERRIDE[manager](a.name, patched ? `^${patched}` : `>${after}`)}. Then run the tests.`,
      url: a.url,
      ...withCwe(cwe),
      details: [range ? `vulnerable: ${range}` : '', cwe.join(', ')].filter(Boolean).join(' · '),
    };
  });
}

/** Up the lockfile's dependents to the project's own dependencies that pull `name` in. */
function directVia(name: string, dependents: string[], graph: { direct: Set<string>; parents: Map<string, Set<string>> }): string[] {
  const found = new Set<string>();
  const seen = new Set<string>([name]);
  const queue = [...new Set([...dependents, ...(graph.parents.get(name) ?? [])])];
  while (queue.length) {
    const n = queue.shift()!;
    if (seen.has(n)) continue;
    seen.add(n);
    if (graph.direct.has(n)) found.add(n);
    else for (const p of graph.parents.get(n) ?? []) queue.push(p);
  }
  return [...found].sort(byCodeUnit);
}

// ---------- npm audit --json (npm 7+: report version 2)

/**
 * Findings from npm's report (src/npm.mts), one per advisory and package, with the same ID as pnpm's for the same
 * advisory and package: a project that moves from one to the other keeps its suppressions. `prodSources`: the
 * advisories `npm audit --omit=dev` also reports. `lock`: package-lock.json, for the installed versions.
 */
export function fromNpmAudit(report: NpmAuditReport, prodSources: Set<number>, lock: PackageLock | undefined): SecurityFinding[] {
  const advisoryOf = (a: NpmAdvisory) => /GHSA-[\w-]+$/.exec(a.url ?? '')?.[0] ?? `npm-${a.source}`;
  // a vulnerable dependency's entry names the package (a string): its own entry has the advisories, one per source
  const all = Object.values(report.vulnerabilities).flatMap((entry) =>
    entry.via.filter((a): a is NpmAdvisory => typeof a === 'object').map((a) => ({ a, v: report.vulnerabilities[a.name] ?? entry })),
  );
  const unique = groupsOf(all, ({ a }) => `${a.source}\0${a.name}`).map(([x]) => x);
  // one source per vulnerable range of a GHSA: one finding of them all
  return groupsOf(unique, ({ a }) => `${advisoryOf(a)}\0${a.name}`).map((group) => {
    const [{ a, v }] = group;
    const list = group.map((x) => x.a);
    const name = a.name;
    const advisory = advisoryOf(a);
    const range = anyRange(list.map((x) => x.range));
    const cwe = [...new Set(list.flatMap((x) => x.cwe ?? []))];
    const versions = installedVersions(lock, v.nodes ?? []);
    const fix = typeof v.fixAvailable === 'object' ? v.fixAvailable : undefined;
    const patched = fixedFromRange(range, versions) ?? (fix?.name === name ? fix.version : undefined);
    const direct = directDependents(report, name);
    const via = direct.length || !fix || fix.name === name ? direct : [fix.name];
    const major = fix?.isSemVerMajor ? ' (a new major version: read its changelog)' : '';
    const override = patched ? `; if there's none yet, add an override "${name}": "^${patched}" in package.json's "overrides"` : '';
    // several ranges: each installed copy to the fix of the range it's in (npm's report doesn't say which is which)
    const inRange = (version: string, r: string | undefined) => {
      const parsed = r ? parseRange(r, 'npm') : undefined;
      const parts = versionParts(version);
      return !!parsed && !!parts && satisfies(parts, parsed);
    };
    const all = list
      .map((x) => {
        const own = versions.filter((ver) => inRange(ver, x.range));
        return { range: x.range, versions: own, fixed: fixedFromRange(x.range, own) };
      })
      .sort((x, y) => compareVersions(x.versions[0] ?? '', y.versions[0] ?? ''));
    const ranges: RangeFix[] = all.some((r) => r.versions.length) ? all.filter((r) => r.versions.length) : all;
    const several = ranges.length > 1;
    const fixedIn = several ? (ranges.every((r) => r.fixed) ? ranges.map((r) => r.fixed).join(', ') : undefined) : patched;
    const auditFix = `Run npm audit fix${fix?.isSemVerMajor ? ' --force' : ''}: it updates ${name}${fix ? ` to ${fix.version}` : ''} within the ranges its dependents allow${major}. Then run the tests.`;
    return {
      id: idOf('audit', `${advisory}\0${name}`),
      check: 'audit',
      severity: mostSevere(list.map((x) => AUDIT_SEVERITY[x.severity] ?? 'medium')),
      score: highest(list.map((x) => x.cvss?.score)),
      area: list.some((x) => prodSources.has(x.source)) ? 'prod-dependency' : 'dev-dependency',
      rule: advisory,
      title: a.title,
      location: `${name}@${versions.join(', ') || '?'}`,
      package: { name, version: versions.join(', '), ecosystem: 'npm', fixedIn, via },
      fixable: !!fixedIn || !!v.fixAvailable,
      fix: several
        ? fix && fix.name !== name
          ? `Upgrade ${fix.name} to ${fix.version}${major}, which brings a fixed ${name} (${perRange(ranges)}). Then run the tests.`
          : fix || v.fixAvailable === true
            ? auditFix
            : rangesFix(name, ranges, v.isDirect, via, 'npm')
        : v.isDirect
          ? patched
            ? `Upgrade ${name} to ${patched} or later${fix?.name === name ? major : ''}, then run the tests.`
            : v.fixAvailable
              ? `Upgrade ${name} (npm audit fix finds the version), then run the tests.`
              : `No patched version yet: check whether the vulnerable code is reachable here, or replace ${name}.`
          : fix && fix.name !== name
            ? `Upgrade ${fix.name} to ${fix.version}${major}, which brings a fixed ${name}${patched ? ` (${patched} or later)` : ''}. Then run the tests.`
            : fix || v.fixAvailable === true
              ? auditFix
              : patched
                ? `Upgrade the dependency that pulls it in (${via.join(', ') || `npm ls ${name}`}) to a release with ${name} ${patched} or later${override}. Then run the tests.`
                : `No patched version yet: check whether the vulnerable code is reachable here, or replace ${name}.`,
      url: a.url,
      ...withCwe(cwe),
      details: [range ? `vulnerable: ${range}` : '', cwe.join(', '), (v.nodes ?? []).slice(0, 3).join(' · ')].filter(Boolean).join(' · '),
    } satisfies SecurityFinding;
  });
}

// ---------- pip-audit (a python project's pinned list), with OSV for what it leaves out

/** Where a python project's pinned list came from: decides the fix advice. */
export type PythonSource = 'uv.lock' | 'Pipfile.lock' | 'requirements' | 'pyproject';

/**
 * Findings from pip-audit's JSON. The rule is the GHSA when the advisory has one (as npm's), else pip-audit's ID
 * (PYSEC-…); the severity and score come from OSV (the GHSA record first: GitHub reviews its label), `medium` and said
 * so when OSV had nothing. `prodNames`: normalized names of the production subset.
 */
export function fromPipAudit(
  report: PipAuditReport,
  prodNames: Set<string>,
  osv: Map<string, OsvInfo | null>,
  source: PythonSource,
  project: string,
): SecurityFinding[] {
  const byId = new Map<string, SecurityFinding>();
  for (const dep of report.dependencies) {
    for (const v of dep.vulns ?? []) {
      const ghsa = [v.id, ...(v.aliases ?? [])].find((x) => x.startsWith('GHSA-'));
      const rule = ghsa ?? v.id;
      const records = [ghsa && osv.get(ghsa), osv.get(v.id)].filter((r): r is OsvInfo => !!r);
      const rated = records.map(osvSeverity).find((s) => s.severity) ?? {};
      // the lowest fix above the pinned version (an advisory can list one per release line)
      const fixedIn =
        lowestAbove(v.fix_versions ?? [], dep.version) ?? records.map((r) => osvFixed(r, 'PyPI', dep.name, dep.version)).find(Boolean);
      const id = idOf('audit', `${rule}\0pypi\0${normalizeName(dep.name)}`);
      if (byId.has(id)) continue; // the same advisory under two IDs
      const cves = [v.id, ...(v.aliases ?? [])].filter((x) => x.startsWith('CVE-'));
      byId.set(id, {
        id,
        check: 'audit',
        severity: rated.severity ?? 'medium',
        score: rated.score,
        area: prodNames.has(normalizeName(dep.name)) ? 'prod-dependency' : 'dev-dependency',
        rule,
        title: records.find((r) => r.summary)?.summary ?? `${rule} in ${dep.name} ${dep.version ?? ''}`.trim(),
        location: `${dep.name}@${dep.version ?? '?'}`,
        package: { name: dep.name, version: dep.version ?? '', ecosystem: 'pypi', fixedIn },
        fixable: !!fixedIn,
        fix: !fixedIn
          ? `No fixed version yet: check whether the vulnerable code is reachable here, or replace ${dep.name}.`
          : {
              'uv.lock': `Upgrade ${dep.name} to ${fixedIn} or later: uv lock --upgrade-package ${dep.name} (raise its constraint in pyproject.toml if that holds it back), then uv sync and run the tests.`,
              'Pipfile.lock': `Raise ${dep.name} to ${fixedIn} or later in the Pipfile (or upgrade the package that pulls it in), then lock again and run the tests.`,
              requirements: `Raise ${dep.name} to ${fixedIn} or later in the requirements file that pins it (or upgrade the package that pulls it in), then run the tests.`,
              pyproject: `Require ${dep.name}>=${fixedIn} in pyproject.toml (or upgrade the package that pulls it in), then run the tests.`,
            }[source],
        url: `https://osv.dev/vulnerability/${rule}`,
        ...withCwe(records.flatMap((r) => r.cwe ?? [])),
        ...withCve(cves),
        details: [
          cves.join(', '),
          `pinned ${dep.version ?? '?'}`,
          project,
          rated.severity ? '' : 'severity unknown (OSV had no rating, or was unreachable)',
        ]
          .filter(Boolean)
          .join(' · '),
      });
    }
  }
  return [...byId.values()];
}

// ---------- dotnet list package --vulnerable, with OSV for the fixed versions

const NUGET_SEVERITY: Record<string, Severity> = { low: 'low', moderate: 'medium', medium: 'medium', high: 'high', critical: 'critical' };

/**
 * Findings from `dotnet list package --vulnerable` (dotnetVulnerabilities). One per advisory and package, whatever the
 * version (as npm's): the ID is the GHSA, the ecosystem and the package name (NuGet's are case-insensitive). A
 * `dev-dependency` only when test projects alone use it: a test project inherits the packages of the projects it
 * references. NuGet gives no fixed version: OSV's, when it has one. `isTest` and `relative` take a project file path
 * as the report gives it.
 */
export function fromDotnetAudit(
  vulns: DotnetVulnerability[],
  isTest: (projectFile: string) => boolean,
  relative: (projectFile: string) => string,
  osv: Map<string, OsvInfo | null>,
  project: string,
): SecurityFinding[] {
  const byId = new Map<string, DotnetVulnerability[]>();
  for (const v of vulns) {
    const id = idOf('audit', `${v.advisory}\0nuget\0${v.package.toLowerCase()}`);
    byId.set(id, [...(byId.get(id) ?? []), v]);
  }
  return [...byId.entries()].map(([id, all]) => {
    const first = all[0];
    const versions = [...new Set(all.map((x) => x.version))];
    const projects = [...new Set(all.flatMap((x) => x.projects))];
    const frameworks = [...new Set(all.flatMap((x) => x.frameworks))];
    const direct = all.some((x) => x.direct);
    const info = osv.get(first.advisory) ?? undefined;
    // above the highest version any project resolved: one release that fixes them all
    const fixedIn = osvFixed(info, 'NuGet', first.package, [...versions].sort(compareVersions).at(-1));
    const name = first.package;
    return {
      id,
      check: 'audit',
      severity: NUGET_SEVERITY[first.severity.toLowerCase()] ?? 'medium',
      score: osvSeverity(info).score,
      area: projects.every(isTest) ? 'dev-dependency' : 'prod-dependency',
      rule: first.advisory,
      title: info?.summary ?? `${first.advisory} in ${name} ${versions.join(', ')}`,
      location: `${name}@${versions.join(', ')}`,
      package: { name, version: versions.join(', '), ecosystem: 'nuget', fixedIn },
      fixable: !!fixedIn,
      fix: !fixedIn
        ? `No fixed version known${info === undefined ? ' (OSV unreachable)' : ''}: read the advisory; check whether the vulnerable code is reachable here, or replace ${name}.`
        : direct
          ? `Update the PackageReference to ${name} ${fixedIn} or later (its PackageVersion, with Central Package Management), then build and run the tests.`
          : `Upgrade the package that pulls in ${name} to a release with ${fixedIn} or later; if there's none yet, add a direct PackageReference to ${name} ${fixedIn}. Then build and run the tests.`,
      url: first.advisoryUrl,
      ...withCwe(info?.cwe),
      ...withCve(info?.aliases ?? []),
      details: [
        `${direct ? 'direct' : 'transitive'} dependency of ${projects.map(relative).join(', ')}`,
        frameworks.join(', '),
        project,
      ].join(' · '),
    } satisfies SecurityFinding;
  });
}

// ---------- composer audit, with composer.lock for versions, dev packages and who pulls each in

const COMPOSER_SEVERITY: Record<string, Severity> = {
  low: 'low',
  moderate: 'medium',
  medium: 'medium',
  high: 'high',
  critical: 'critical',
};

/**
 * Findings from `composer audit --format=json --locked` (composer.mts). The rule is the GHSA when the advisory has one
 * (as npm's), else its CVE, else Packagist's PKSA ID; an advisory listed twice (GitHub's and FriendsOfPHP's, one CVE)
 * is one finding. The severity is Composer's, else OSV's (by the GHSA or CVE), else `medium` and said so; the fixed
 * version comes from the advisory's own constraints, else OSV. `locked`: lockedPackages(composer.lock, composer.json).
 * Abandoned packages are `note` findings: no vulnerability known, but no fix will come for the next one.
 */
export function fromComposerAudit(
  report: ComposerAuditReport,
  locked: Map<string, LockedPackage>,
  osv: Map<string, OsvInfo | null>,
  project: string,
): SecurityFinding[] {
  const advisories = composerAdvisories(report);
  // a CVE that some entry has a GHSA for: the entries with only the CVE are the same advisory
  const ghsaByCve = new Map<string, string>();
  for (const a of advisories) {
    const ghsa = ghsaOf(a);
    if (ghsa && a.cve) ghsaByCve.set(a.cve, ghsa);
  }
  const byId = new Map<string, SecurityFinding>();
  for (const a of advisories) {
    const name = a.packageName;
    const pkg = locked.get(name.toLowerCase());
    const version = pkg ? plainVersion(pkg.version) : undefined;
    const ghsa = ghsaOf(a) ?? (a.cve ? ghsaByCve.get(a.cve) : undefined);
    const rule = ghsa ?? a.cve ?? a.advisoryId;
    const id = idOf('audit', `${rule}\0packagist\0${name.toLowerCase()}`);
    if (byId.has(id)) continue;
    const records = [ghsa && osv.get(ghsa), a.cve && osv.get(a.cve)].filter((r): r is OsvInfo => !!r);
    const rated = records.map(osvSeverity).find((x) => x.severity) ?? {};
    const own = a.severity ? COMPOSER_SEVERITY[a.severity.toLowerCase()] : undefined;
    const severity = own ?? rated.severity;
    const fixedIn =
      fixedFromConstraint(a.affectedVersions, version) ?? records.map((r) => osvFixed(r, 'Packagist', name, version)).find(Boolean);
    const via = pkg?.via.filter((v) => v !== name.toLowerCase()) ?? [];
    byId.set(id, {
      id,
      check: 'audit',
      severity: severity ?? 'medium',
      score: osvSeverity(records[0]).score,
      area: pkg?.dev ? 'dev-dependency' : 'prod-dependency',
      rule,
      title: a.title || `${rule} in ${name} ${version ?? ''}`.trim(),
      location: `${name}@${version ?? '?'}`,
      package: { name, version: version ?? '', ecosystem: 'packagist', fixedIn, via: via.length ? via : undefined },
      fixable: !!fixedIn,
      fix: !fixedIn
        ? `No fixed version yet: check whether the vulnerable code is reachable here, or replace ${name}.`
        : pkg?.direct || !via.length
          ? `Upgrade ${name} to ${fixedIn} or later: composer update ${name} --with-dependencies (raise its constraint in composer.json first if it doesn't allow ${fixedIn}), then run the tests.`
          : `Upgrade ${name} to ${fixedIn} or later: composer update ${name} --with-dependencies; if ${via.join(', ')} holds it back (composer why ${name} shows how), upgrade that one. Then run the tests.`,
      url: ghsa ? `https://github.com/advisories/${ghsa}` : (a.link ?? `https://packagist.org/security-advisories/${a.advisoryId}`),
      ...withCwe(records.flatMap((r) => r.cwe ?? [])),
      ...withCve([a.cve ?? undefined, ...records.flatMap((r) => r.aliases)]),
      details: [
        [a.cve !== rule ? a.cve : '', a.advisoryId].filter(Boolean).join(', '),
        `locked ${version ?? '?'}`,
        pkg ? (pkg.direct ? 'direct dependency' : `pulled in by ${via.join(', ') || '?'}`) : '',
        project,
        severity ? '' : 'severity unknown (Composer and OSV had no rating, or OSV was unreachable)',
      ]
        .filter(Boolean)
        .join(' · '),
    });
  }
  for (const { name, replacement } of abandonedPackages(report)) {
    const pkg = locked.get(name.toLowerCase());
    const version = pkg ? plainVersion(pkg.version) : undefined;
    const id = idOf('audit', `abandoned\0packagist\0${name.toLowerCase()}`);
    byId.set(id, {
      id,
      check: 'audit',
      severity: 'note',
      area: pkg?.dev ? 'dev-dependency' : 'prod-dependency',
      rule: 'abandoned',
      title: `${name} is abandoned: no more fixes, security ones included`,
      location: `${name}@${version ?? '?'}`,
      package: { name, version: version ?? '', ecosystem: 'packagist' },
      fixable: false,
      fix: replacement
        ? `Replace ${name} with ${replacement}, its maintainers' suggestion, then run the tests.`
        : `Replace ${name} (no replacement was suggested), or take over its maintenance.`,
      url: `https://packagist.org/packages/${name}`,
      cwe: ['CWE-1104'], // use of unmaintained third-party components
      details: [`locked ${version ?? '?'}`, pkg && !pkg.direct ? `pulled in by ${pkg.via.join(', ') || '?'}` : '', project]
        .filter(Boolean)
        .join(' · '),
    });
  }
  return [...byId.values()];
}

// ---------- eol: runtimes, frameworks and images past their end of life (eol.mts)

const releaseName = (r: EolRelease) => `${r.name}${r.codename ? ` (${r.codename})` : ''}`;

/**
 * Findings from the pins eol.mts found past (or near) their end of life. One per product, release line and file: the
 * same Node line in .nvmrc and the Dockerfile is two places to change. Past its end of life `high`, ending within 90
 * days `low`; one step lower for a dev dependency, a test project or a build stage.
 */
/** What runs an image as it is pulled: the fix says how to move it, the details what it is. */
const RUNS_FIX: Record<'compose' | 'kubernetes' | 'helm', (name: string, target: string, where: string) => string> = {
  compose: (name, target, where) =>
    `Move service ${name}'s image to ${target} (${where}), then pull it (docker compose pull) and run the tests`,
  kubernetes: (name, target, where) =>
    `Move ${name}'s image to ${target} (${where}), roll it out (kubectl apply, or the pipeline that deploys it) and run the tests`,
  helm: (name, target, where) => `Move ${name} to ${target} (${where}), upgrade the release (helm upgrade) and run the tests`,
};
const RUNS_LABEL: Record<'compose' | 'kubernetes' | 'helm', (name: string) => string> = {
  compose: (name) => `Compose service ${name}`,
  kubernetes: (name) => `Kubernetes ${name}`,
  helm: (name) => `Helm values ${name}`,
};
const RUNS_FILE = { compose: 'Compose file', kubernetes: 'manifest', helm: 'values file' };

export function fromEol(hits: EolHit[]): SecurityFinding[] {
  const byId = new Map<string, SecurityFinding>();
  for (const hit of hits) {
    const { pin, product, release, status, step, latest } = hit;
    if (status === 'behind') {
      const finding = behindFinding(hit);
      byId.set(finding.id, finding);
      continue;
    }
    const id = idOf('eol', `${product.name}\0${release.name}\0${pin.file}`);
    const severity: Severity = status === 'ended' ? (pin.secondary ? 'medium' : 'high') : pin.secondary ? 'note' : 'low';
    const seen = byId.get(id);
    if (seen) {
      // the same line twice in one file (two build stages): the more urgent one, both named
      if (SEVERITIES.indexOf(severity) < SEVERITIES.indexOf(seen.severity)) Object.assign(seen, { severity, line: pin.line });
      if (!seen.details?.includes(pin.what)) seen.details = `${pin.what} · ${seen.details}`;
      continue;
    }
    const name = `${product.label} ${releaseName(release)}`;
    const when = release.eolFrom ? ` on ${release.eolFrom}` : '';
    const until = (r: EolRelease) => (r.eolFrom ? ` (until ${r.eolFrom})` : '');
    const target = !step
      ? `a supported ${product.label} release`
      : latest && latest.name !== step.name
        ? `${product.label} ${step.name}${until(step)}, the smallest step, or ${latest.name}${until(latest)}, the latest`
        : `${product.label} ${step.name}${until(step)}`;
    const where = `${pin.what} in ${pin.file}`;
    const fix = pin.range
      ? `Allow ${target}: widen ${where} ("${pin.range.text}") once the project runs on it, then run the tests.`
      : pin.kind === 'framework'
        ? `Upgrade ${pin.what} to ${target}: a major upgrade, so follow ${product.label}'s upgrade guide one release at a time, then run the tests.`
        : pin.runs
          ? `${RUNS_FIX[pin.runs.by](pin.runs.name, target, where)}: what keeps data (a database) may need it upgraded first, as ${product.label}'s upgrade guide says.`
          : pin.kind === 'image'
            ? `Move the image to ${target} (${where}), rebuild and run the tests.`
            : `Move to ${target}: change ${where}, and wherever else the version is set (CI, Dockerfile, hosting), then run the tests.`;
    byId.set(id, {
      id,
      check: 'eol',
      severity,
      area: pin.kind === 'image' ? 'image' : pin.secondary ? 'dev-dependency' : 'prod-dependency',
      rule: `eol/${product.name}`,
      title: status === 'ended' ? `${name} reached its end of life${when}` : `${name} reaches its end of life${when}`,
      location: pin.line ? `${pin.file}:${pin.line}` : pin.file,
      file: pin.file,
      line: pin.line,
      package: pin.package ? { ...pin.package, fixedIn: step?.latest } : undefined,
      fix,
      fixable: false,
      url: `https://endoflife.date/${product.name}`,
      cwe: ['CWE-1104'], // use of unmaintained third-party components
      details: [
        pin.range
          ? `${pin.what} "${pin.range.text}" allows only releases past or near their end of life`
          : `${pin.what} ${pin.version ?? ''}`.trim(),
        pin.runs ? RUNS_LABEL[pin.runs.by](pin.runs.name) : '',
        pin.secondary
          ? pin.runs
            ? `a development or test ${RUNS_FILE[pin.runs.by]}`
            : pin.kind === 'image'
              ? 'a build stage'
              : 'dev or test only'
          : '',
        pin.project ?? '',
      ]
        .filter(Boolean)
        .join(' · '),
    });
  }
  return [...byId.values()];
}

/**
 * A version behind its line's latest (BEHIND_PRODUCTS: WordPress), whose security fixes come only as that release:
 * medium (low for a dev pin), as the security releases it lacks aren't named. Its own ID: the line, the file and
 * "behind", so it stays while the site keeps falling behind and is gone once updated.
 */
function behindFinding({ pin, product, release, latest }: EolHit): SecurityFinding {
  const id = idOf('eol', `${product.name}\0${release.name}\0${pin.file}\0behind`);
  const newest = release.latest!;
  const composer = pin.package?.ecosystem === 'packagist';
  const how = composer
    ? `composer update ${pin.what}, with its version constraint allowing it`
    : product.name === 'wordpress'
      ? "wp core update --minor, or Dashboard → Updates, and commit it: WordPress doesn't update itself in a git checkout"
      : `change ${pin.what} in ${pin.file}`;
  const further =
    latest && latest.name !== release.name ? `; later, plan the move to ${product.label} ${latest.name}, the newest release` : '';
  return {
    id,
    check: 'eol',
    severity: pin.secondary ? 'low' : 'medium',
    area: pin.secondary ? 'dev-dependency' : 'prod-dependency',
    rule: `eol/${product.name}/behind`,
    title: `${product.label} ${pin.version} is behind ${newest}, the latest ${releaseName(release)} release`,
    location: pin.line ? `${pin.file}:${pin.line}` : pin.file,
    file: pin.file,
    line: pin.line,
    package: pin.package ? { ...pin.package, fixedIn: newest } : undefined,
    fix: `Update to ${product.label} ${newest} (${how}) and check the site${further}.`,
    fixable: false,
    url: `https://endoflife.date/${product.name}`,
    cwe: ['CWE-1395'], // dependency on vulnerable third-party component
    details: [
      `${pin.what} ${pin.version}; ${product.label} delivers each line's security fixes only as that line's next release`,
      pin.secondary ? 'dev or test only' : '',
      pin.project ?? '',
    ]
      .filter(Boolean)
      .join(' · '),
  };
}

// ---------- audit: one part per project, merged into the one check

/** One project's audit: its findings, or why it couldn't be audited. */
export interface AuditPart {
  /** the project as people know it: "node web", "python ." */
  project: string;
  /** what was audited, in words: "dependencies in web/pnpm-lock.yaml" */
  target: string;
  tool?: string;
  /** the tool's raw report, relative to the repository root */
  report?: string;
  findings: SecurityFinding[];
  /** why this project couldn't be audited (a missing tool or lockfile, a failed run): the others still count */
  problem?: string;
  /** what of this project no audit covers, and why (a WordPress site's plugins: no feed): not a failure, never clean */
  unchecked?: string;
  /** a node project's install posture (posture.mts): read from its files, so there even when its audit failed */
  posture?: SecurityFinding[];
  /** its production dependencies' licences against the policy (fromLicences), when there is one */
  licences?: { findings: SecurityFinding[]; problem?: string };
}

/**
 * The audit check from its parts. The same finding from two projects (same ID: same advisory and package) is one, a
 * production dependency if either says so. A part with a problem doesn't hide the others' findings: the check fails
 * only when no part could be audited, and otherwise carries the problems as its reason. A part left unchecked goes in
 * the reason too; when no part was checked and none failed, the check is skipped, never clean.
 */
export function mergeAudit(parts: AuditPart[]): Pick<CheckResult, 'status' | 'reason' | 'target' | 'tool' | 'report' | 'findings'> {
  if (!parts.length)
    return {
      status: 'skipped',
      reason: 'no node, python, dotnet, php or wordpress project, and no script or page, found',
      target: 'dependencies',
      findings: [],
    };
  const ok = parts.filter((p) => !p.problem && !p.unchecked);
  const problems = parts.filter((p) => p.problem).map((p) => p.problem!);
  const reasons = [
    ...problems,
    ...parts.filter((p) => p.unchecked && !p.problem).map((p) => p.unchecked!),
    ...parts.filter((p) => p.licences?.problem).map((p) => p.licences!.problem!),
  ];
  const target = parts.map((p) => p.target).join(', ');
  // read from the project's own files (and registries): there whatever its audit did
  const posture = parts.flatMap((p) => [...(p.posture ?? []), ...(p.licences?.findings ?? [])]);
  if (!ok.length) return { status: problems.length ? 'error' : 'skipped', reason: reasons.join('; '), target, findings: posture };
  const byId = new Map<string, SecurityFinding>();
  for (const f of [...ok.flatMap((p) => p.findings), ...posture]) {
    const seen = byId.get(f.id);
    if (!seen) byId.set(f.id, f);
    else {
      if (f.area === 'prod-dependency') seen.area = 'prod-dependency';
      if (seen.package && f.package?.via) seen.package.via = [...new Set([...(seen.package.via ?? []), ...f.package.via])];
    }
  }
  const findings = [...byId.values()];
  const tools = [...new Set(ok.map((p) => p.tool).filter(Boolean))];
  return {
    status: findings.length ? 'findings' : 'clean',
    reason: reasons.length ? reasons.join('; ') : undefined,
    target,
    tool: tools.length ? tools.join(', ') : undefined,
    report: ok.find((p) => p.report)?.report,
    findings,
  };
}

// ---------- the licences of a project's production dependencies (licences.mts), part of audit

/**
 * A finding per production dependency whose licence the policy denies (high) or that has no licence to judge (low),
 * those in "licences.packages" left out. One per package, whatever its versions: the ID is the ecosystem and the name,
 * so it stays while the package does. `label` names the project ("node web").
 */
export function fromLicences(packages: PackageLicence[], policy: LicencePolicy, label: string): SecurityFinding[] {
  const byName = new Map<string, PackageLicence[]>();
  for (const p of packages) {
    if (matchesAny(p.name, Object.keys(policy.packages), p.ecosystem !== 'npm' && p.ecosystem !== 'composer')) continue;
    const key = `${p.ecosystem}\0${p.ecosystem === 'nuget' ? p.name.toLowerCase() : p.name}`;
    byName.set(key, [...(byName.get(key) ?? []), p]);
  }
  const findings: SecurityFinding[] = [];
  for (const [key, all] of byName) {
    const judged = all.map((p) => ({ p, v: judge(p.licence, policy.deny) }));
    const denied = judged.filter((x) => x.v.verdict === 'denied');
    const unknown = judged.filter((x) => x.v.verdict === 'unknown');
    const worst = denied.length ? denied : unknown;
    if (!worst.length) continue;
    const { p } = worst[0];
    const versions = [...new Set(worst.map((x) => x.p.version))].join(', ');
    const ids = [...new Set(denied.flatMap((x) => (x.v.verdict === 'denied' ? x.v.denied : [])))];
    const why = (x: (typeof judged)[number]) => (x.v.verdict === 'unknown' ? (x.p.missing ?? x.v.why) : '');
    findings.push({
      id: idOf('audit', `licence\0${key}`),
      check: 'audit',
      severity: denied.length ? 'high' : 'low',
      area: 'prod-dependency',
      rule: denied.length ? 'licence/denied' : 'licence/unknown',
      title: denied.length
        ? `${p.name} ${versions}: ${p.licence}, denied by the licence policy (${ids.join(', ')})`
        : `${p.name} ${versions}: licence unknown (${why(worst[0])})`,
      location: `${p.name}@${versions}`,
      package: { name: p.name, version: versions, ecosystem: p.ecosystem },
      fix: denied.length
        ? `A production dependency under ${ids.join(' and ')}, which "licences.deny" in scanboard.json denies: replace ${p.name}, get it under another licence (some are dual-licensed commercially), or accept it in "licences.packages" with why.`
        : `Find ${p.name}'s licence (its repository, the files it ships): acceptable, add it to "licences.packages" with the licence and why; not, replace it.`,
      details: [p.source ? `read from ${p.source}` : undefined, label].filter(Boolean).join(' · '),
      licence: true,
    });
  }
  return findings;
}

// ---------- the install posture of a node project (posture.mts), part of audit

const POSTURE_CWE: Record<PostureRule, string> = {
  'install-scripts': 'CWE-829', // inclusion of functionality from an untrusted control sphere
  'release-age': 'CWE-1357', // reliance on insufficiently trustworthy component
  git: 'CWE-829',
  tarball: 'CWE-829',
  integrity: 'CWE-494', // download of code without integrity check
  'registry-host': 'CWE-829',
};

/**
 * A finding per problem of a project (`dir`, its folder): settings and lockfile, in the `config` area. No `package`:
 * a setting isn't an advisory, so KEV and EPSS don't apply. The ID is the rule and the project's folder (and the host,
 * for one registry from another), so it stays while the problem does, whatever the packages it lists.
 */
export function fromPosture(problems: PostureProblem[], dir: string): SecurityFinding[] {
  const where = dir === '.' ? '' : `${dir}/`;
  return problems.map((p) => ({
    id: idOf('audit', `posture\0${p.rule}\0${dir}${p.key ? `\0${p.key}` : ''}`),
    check: 'audit',
    severity: p.severity,
    area: 'config',
    rule: `posture/${p.rule}`,
    title: p.title,
    location: `${where}${p.file}${p.line ? `:${p.line}` : ''}`,
    file: `${where}${p.file}`,
    ...(p.line ? { line: p.line } : {}),
    fix: p.fix,
    cwe: [POSTURE_CWE[p.rule]],
    details: p.details,
  }));
}

// ---------- docker scout cves --format sarif

interface ScoutRule {
  id: string;
  helpUri?: string;
  properties?: {
    'security-severity'?: string;
    cvssV3_severity?: string;
    fixed_version?: string;
    affected_version?: string;
    purls?: string[];
  };
}
export interface ScoutSarif {
  runs: {
    tool: { driver: { name?: string; version?: string; rules?: ScoutRule[] } };
    results?: {
      ruleId: string;
      message?: { text?: string };
      locations?: { physicalLocation?: { artifactLocation?: { uri?: string } } }[];
    }[];
    /** SARIF's property bag: scanboard's scout.sarif of several images names each run's (`image`) */
    properties?: Record<string, unknown>;
  }[];
}

/** pkg:apk/alpine/musl@1.2.6-r3?os_name=alpine → { ecosystem: apk, name: musl, version: 1.2.6-r3 } */
export function parsePurl(purl: string): { ecosystem: string; name: string; version: string } {
  const m = /^pkg:([^/]+)\/(.+?)@([^?#]+)/.exec(purl);
  if (!m) return { ecosystem: '?', name: purl, version: '?' };
  const name = decodeURIComponent(m[2]);
  // apk/deb packages carry their distribution as a namespace (alpine/musl): keep the package name
  return { ecosystem: m[1], name: m[1] === 'npm' ? name : name.split('/').pop()!, version: decodeURIComponent(m[3]) };
}

/**
 * The fields of a Scout result's message ("Package          :pkg:npm/qs@6.7.0", "Fixed version    :6.7.3"…): the
 * result's own package and versions. The rule's properties merge every package the CVE was found in (its purls, and
 * one package's ranges), so they describe a result only when the rule has a single package.
 */
function scoutMessage(text: string | undefined): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const line of (text ?? '').split(/\r?\n/)) {
    const colon = line.indexOf(':');
    const key = line.slice(0, Math.max(colon, 0)).trim();
    const value = line.slice(colon + 1).trim();
    if (colon >= 0 && /^[A-Za-z][A-Za-z ]*$/.test(key) && value) fields[key.toLowerCase()] = value;
  }
  return fields;
}

/**
 * The image check's key for a vulnerability in a package, the same whether Scout or Trivy found it: the advisory ID,
 * and the package URL without its qualifiers (distro, arch, os_version: each tool writes its own), percent-encoding
 * undone (%40scope, 7%2Bdeb12u4), and a Debian or RPM version without its epoch. OS packages are named by their
 * source package, as Scout names them (openssl, not libssl3 and libcrypto3: trivySourcePackage).
 */
export function imageKey(vulnerability: string, purl: string): string {
  let base = purl.split(/[?#]/)[0];
  try {
    base = decodeURIComponent(base);
  } catch {
    // a malformed escape: kept as written
  }
  const at = base.lastIndexOf('@');
  if (at > 0 && /^pkg:(deb|rpm)\//.test(base)) base = `${base.slice(0, at + 1)}${base.slice(at + 1).replace(/^\d+:/, '')}`;
  return `${vulnerability}\0${base}`;
}

/** A language package's files in an image, as one sorted list without leading slashes; none for an OS package. */
const imagePaths = (ecosystem: string, ...lists: (Iterable<string> | undefined)[]): string[] | undefined => {
  if (OS_ECOSYSTEMS.has(ecosystem)) return undefined;
  const all = [...new Set(lists.flatMap((l) => [...(l ?? [])]).map((p) => p.replace(/^\/+/, '')))].sort(byCodeUnit);
  return all.length ? all : undefined;
};
const withPaths = (f: SecurityFinding, paths: string[] | undefined): SecurityFinding =>
  paths && f.package ? { ...f, package: { ...f.package, paths } } : f;

/**
 * Scout's or Trivy's findings of several images as one list: the same CVE in the same package (one ID) is one finding,
 * its location naming every image that ships it (`web:1, worker:1: npm/x@1.0.0`), as an advisory in two projects is.
 */
export function mergeImageFindings(perImage: { image: string; findings: SecurityFinding[] }[]): SecurityFinding[] {
  const byId = new Map<string, { f: SecurityFinding; images: string[]; rest: string }>();
  for (const { image, findings } of perImage)
    for (const f of findings) {
      const rest = f.location.startsWith(`${image}: `) ? f.location.slice(image.length + 2) : f.location;
      const seen = byId.get(f.id);
      if (seen) {
        if (!seen.images.includes(image)) seen.images.push(image);
        seen.f = withPaths(seen.f, imagePaths(seen.f.package?.ecosystem ?? '', seen.f.package?.paths, f.package?.paths));
      } else byId.set(f.id, { f, images: [image], rest });
    }
  return [...byId.values()].map(({ f, images, rest }) => (images.length > 1 ? { ...f, location: `${images.join(', ')}: ${rest}` } : f));
}

/**
 * Findings from Scout's SARIF. One per vulnerability and package (imageKey), whatever the number of places it was
 * found: Scout reports each copy (npm's own glob and pnpm's, in an image with both), and the copies' paths are merged
 * into one finding.
 */
export function fromScout(sarif: ScoutSarif, image: string): SecurityFinding[] {
  const byId = new Map<string, { f: SecurityFinding; affected?: string; paths: Set<string> }>();
  for (const run of sarif.runs) {
    const rules = new Map((run.tool.driver.rules ?? []).map((r) => [r.id, r]));
    for (const res of run.results ?? []) {
      const rule = rules.get(res.ruleId);
      const p = rule?.properties ?? {};
      const own = scoutMessage(res.message?.text);
      // the result's package: its message's; the rule's only when it has one (or the message none)
      const purl = own.package?.startsWith('pkg:') ? own.package : (p.purls?.[0] ?? '');
      const single = !own.package && (p.purls?.length ?? 0) <= 1;
      const fixedVersion = own['fixed version'] ?? (single ? p.fixed_version : undefined);
      const affected = own['affected range'] ?? (single ? p.affected_version : undefined);
      const paths = (res.locations ?? []).map((l) => l.physicalLocation?.artifactLocation?.uri).filter(Boolean) as string[];
      const id = idOf('image', imageKey(res.ruleId, purl));
      const seen = byId.get(id);
      if (seen) {
        for (const path of paths) seen.paths.add(path);
        continue;
      }
      const pkg = parsePurl(purl);
      const scoreText = own['cvss score'] ?? p['security-severity'];
      const parsed = scoreText !== undefined ? Number(scoreText) : Number.NaN;
      const score = Number.isNaN(parsed) ? undefined : parsed;
      const named = (own.severity ?? p.cvssV3_severity)?.toLowerCase();
      const severity: Severity =
        score !== undefined
          ? severityOfScore(score)
          : (SEVERITIES as readonly string[]).includes(named ?? '')
            ? (named as Severity)
            : 'medium';
      const fixedIn = fixedVersion && !/not fixed/i.test(fixedVersion) ? fixedVersion : undefined;
      byId.set(id, {
        f: {
          id,
          check: 'image',
          severity,
          score,
          area: 'image',
          rule: res.ruleId,
          title: `${res.ruleId} in ${pkg.name} ${pkg.version}`,
          location: `${image}: ${pkg.ecosystem}/${pkg.name}@${pkg.version}`,
          package: { name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem, fixedIn, ...(purl ? { purl } : {}) },
          fixable: !!fixedIn,
          fix: !fixedIn
            ? 'No fixed version yet: check whether the app uses the affected part, and re-check later.'
            : pkg.ecosystem === 'npm'
              ? `Upgrade ${pkg.name} to ${fixedIn} (via the dependency that ships it), rebuild the image and re-scan.`
              : `Fixed in ${pkg.ecosystem} package ${pkg.name} ${fixedIn}: rebuild on a newer base image (docker build --pull), or upgrade the package in the Dockerfile (apk upgrade), then re-scan.`,
          url: rule?.helpUri,
        },
        affected,
        paths: new Set(paths),
      });
    }
  }
  return [...byId.values()].map(({ f, affected, paths }) => {
    const list = [...paths].sort(byCodeUnit);
    f.details = [
      affected ? `affected: ${affected}` : '',
      list.length ? `files: ${list.slice(0, 3).join(', ')}${list.length > 3 ? '…' : ''}` : '',
    ]
      .filter(Boolean)
      .join(' · ');
    return withPaths(f, imagePaths(f.package?.ecosystem ?? '', paths));
  });
}

// ---------- trivy config --format json (trivy.mts): the iac check

const TRIVY_SEVERITY: Record<string, Severity> = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low' };

/**
 * Findings from `trivy config` on the repository: one per check a file failed, at the lines it names. The ID: the
 * check, the file and the code it points at (code-key.mts, as Semgrep's: they survive lines moving), or the check, the
 * file and the resource when it names no line (a Dockerfile without USER); the same twice in one file is told apart by
 * order. Configuration, whatever the folder (a Dockerfile in a python project's root is still configuration), unless
 * it's a test's. `keyOf`: codeKeys(root).
 *
 * scanboard's Compose checks (`SB-COMPOSE-…`, rules/compose) name no line, as Trivy reads Compose files as plain YAML:
 * their resource is the setting's path (`services.web.privileged`), which keys the ID (a service renamed is a new
 * finding, a line moved isn't) and which `lineOf` (composeLine over the file's text) turns into the location's line.
 */
export function fromIac(
  report: TrivyReport,
  keyOf: (rule: string, path: string, start: number, end: number) => string,
  areas?: Areas,
  lineOf?: (path: string, resource: string) => number | undefined,
): SecurityFinding[] {
  const seen = new Map<string, number>();
  return trivyMisconfigurations(report).map(({ m, result }) => {
    const file = result.Target.replace(/\\/g, '/');
    const cause = m.CauseMetadata ?? {};
    const line = cause.StartLine && cause.StartLine > 0 ? cause.StartLine : undefined;
    const resource = cause.Resource ?? '';
    const key = line ? keyOf(`${m.ID}\0${resource}`, file, line, Math.max(line, cause.EndLine ?? line)) : `${m.ID}\0${file}\0${resource}`;
    const n = (seen.get(key) ?? 0) + 1;
    seen.set(key, n);
    const resolution = m.Resolution?.trim().replace(/\.?$/, '.');
    // after the key: a Compose check's line is only where to look
    const at = line ?? (result.Type === 'yaml' && resource ? lineOf?.(file, resource) : undefined);
    return {
      id: idOf('iac', n > 1 ? `${key}\0${n}` : key),
      check: 'iac',
      severity: TRIVY_SEVERITY[m.Severity?.toUpperCase()] ?? 'medium',
      area: areaOfFile(file, areas) === 'tests' ? 'tests' : 'config',
      rule: m.ID,
      title: m.Title ?? m.ID,
      location: at ? `${file}:${at}` : file,
      file,
      ...(at ? { line: at } : {}),
      fix: `${resolution ? `${resolution} ` : ''}A setting that is right for this deployment is suppressed with a reason in "suppressions" in scanboard.json, not with a trivy:ignore comment.`,
      url: m.PrimaryURL,
      details: [m.Message, resource && `resource ${resource}`, m.Description].filter(Boolean).join(' · '),
    };
  });
}

// ---------- trivy image --format json (trivy.mts)

/**
 * Findings from Trivy's report on the image. One per vulnerability and package (imageKey, as Scout's), whatever the
 * number of places it was found (a package copied twice in node_modules); an OS package by its source package, as
 * Scout names it: OpenSSL's CVE is one finding in openssl, not one each in libssl3 and libcrypto3, which its details
 * list. The severity is Trivy's (the distribution's rating for OS packages); the score the CVSS 3 base score of the
 * source it rated with. The fix, the lowest fixed version above the installed one.
 */
export function fromTrivy(report: TrivyReport, image: string): SecurityFinding[] {
  const byId = new Map<string, { f: SecurityFinding; paths: Set<string>; binaries: Set<string>; status?: string }>();
  for (const { v, result } of trivyVulnerabilities(report)) {
    const source = trivySourcePackage(v, result);
    const purl = source?.purl ?? v.PkgIdentifier?.PURL ?? '';
    const pkg = purl ? parsePurl(purl) : { ecosystem: result.Type ?? 'unknown', name: v.PkgName, version: v.InstalledVersion };
    const id = idOf('image', imageKey(v.VulnerabilityID, purl || `${pkg.ecosystem}/${pkg.name}@${pkg.version}`));
    const seen = byId.get(id);
    if (seen) {
      if (v.PkgPath) seen.paths.add(v.PkgPath);
      if (source) seen.binaries.add(v.PkgName);
      continue;
    }
    const cvss = v.CVSS ?? {};
    const score = (v.SeveritySource ? cvss[v.SeveritySource]?.V3Score : undefined) ?? cvss.nvd?.V3Score ?? cvss.ghsa?.V3Score;
    const severity = TRIVY_SEVERITY[v.Severity?.toUpperCase()] ?? (score !== undefined ? severityOfScore(score) : 'medium');
    const fixedIn = v.FixedVersion
      ? lowestAbove(
          v.FixedVersion.split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          v.InstalledVersion,
        )
      : undefined;
    const os = result.Class === 'os-pkgs';
    const upgrade =
      result.Type === 'alpine' ? 'apk upgrade' : /debian|ubuntu/.test(result.Type ?? '') ? 'apt-get upgrade' : 'its package manager';
    const fix = !fixedIn
      ? v.Status === 'will_not_fix'
        ? `The distribution won't fix it in ${pkg.name}: check whether the app uses the affected part; a newer base image release may drop or replace the package.`
        : 'No fixed version yet: check whether the app uses the affected part, and re-check later.'
      : os
        ? `Fixed in ${pkg.ecosystem} package ${pkg.name} ${fixedIn}: rebuild on a newer base image (docker build --pull), or upgrade the package in the Dockerfile (${upgrade}), then re-scan.`
        : /(^|\/)usr\/local\/lib\/node_modules\/(npm|corepack)\//.test(v.PkgPath ?? '')
          ? `Fixed in ${pkg.name} ${fixedIn}, inside the npm that the Node.js base image ships: rebuild on a newer base image, or leave npm out of the final stage, then re-scan.`
          : `Upgrade ${pkg.name} to ${fixedIn} (via the dependency that ships it), rebuild the image and re-scan.`;
    const f: SecurityFinding = {
      id,
      check: 'image',
      severity,
      score,
      area: 'image',
      rule: v.VulnerabilityID,
      title: v.Title
        ? `${v.VulnerabilityID} in ${pkg.name} ${pkg.version}: ${v.Title}`
        : `${v.VulnerabilityID} in ${pkg.name} ${pkg.version}`,
      location: `${image}: ${pkg.ecosystem}/${pkg.name}@${pkg.version}`,
      package: { name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem, fixedIn, ...(purl ? { purl } : {}) },
      fixable: !!fixedIn,
      fix,
      url: v.PrimaryURL,
      ...withCwe(v.CweIDs),
    };
    byId.set(id, { f, paths: new Set(v.PkgPath ? [v.PkgPath] : []), binaries: new Set(source ? [v.PkgName] : []), status: v.Status });
  }
  return [...byId.values()].map(({ f, paths, binaries, status }) => {
    const list = [...paths].sort(byCodeUnit);
    // the binary packages built from the source one, when they aren't just it
    const built = [...binaries].sort(byCodeUnit);
    f.details = [
      built.length && (built.length > 1 || built[0] !== f.package?.name) ? `packages: ${built.join(', ')}` : '',
      list.length ? `files: ${list.slice(0, 3).join(', ')}${list.length > 3 ? '…' : ''}` : '',
      status && status !== 'fixed' && status !== 'affected' ? `status: ${status.replace(/_/g, ' ')}` : '',
    ]
      .filter(Boolean)
      .join(' · ');
    return withPaths(f, imagePaths(f.package?.ecosystem ?? '', paths));
  });
}

// ---------- the image check: Scout's and Trivy's findings as one list

export type ImageScanner = 'scout' | 'trivy';
const SCANNER_LABEL: Record<ImageScanner, string> = { scout: 'Docker Scout', trivy: 'Trivy' };
/** a distribution's own packages: their severity and fixed version are the distribution's, which Trivy reads */
const OS_ECOSYSTEMS = new Set(['apk', 'deb', 'rpm']);
const RANK = (s: Severity) => SEVERITIES.indexOf(s);

/**
 * The image check's findings: each scanner's (fromScout, fromTrivy, already merged across images) as one list. Their
 * IDs are computed alike (imageKey), so the same CVE in the same package is one finding, whichever found it and
 * whichever ran. Found by both: the title, link and CWEs are Trivy's (its pages need no login); the severity, for an
 * OS package, the distribution's (Trivy's), else the higher of the two; the fixed version, for an OS package, the
 * distribution's when it names one, else the lowest either names. Its details say which found it: one found by a
 * single scanner while both ran is worth a look (Scout's OS findings Trivy doesn't list are often fixed only in a
 * newer release of the distribution).
 */
export function mergeImageScans(scans: { scanner: ImageScanner; findings: SecurityFinding[] }[]): SecurityFinding[] {
  const byId = new Map<string, Partial<Record<ImageScanner, SecurityFinding>>>();
  for (const { scanner, findings } of scans)
    for (const f of findings) {
      const seen = byId.get(f.id) ?? {};
      seen[scanner] ??= f;
      byId.set(f.id, seen);
    }
  const ran = scans.map((s) => s.scanner);
  const join = (...parts: (string | undefined)[]) => parts.filter(Boolean).join(' · ');
  return [...byId.values()].map(({ scout, trivy }) => {
    if (!scout || !trivy) {
      const f = (scout ?? trivy)!;
      const by = scout ? 'scout' : 'trivy';
      const alone =
        ran.length < 2
          ? `found by ${SCANNER_LABEL[by]}`
          : by === 'scout' && OS_ECOSYSTEMS.has(f.package?.ecosystem ?? '')
            ? "found by Docker Scout only: Trivy, which reads the distribution's own security data, doesn't list it"
            : `found by ${SCANNER_LABEL[by]} only`;
      return { ...f, details: join(alone, f.details) };
    }
    const os = OS_ECOSYSTEMS.has(trivy.package?.ecosystem ?? '');
    const rated = os || RANK(trivy.severity) <= RANK(scout.severity) ? trivy : scout;
    const installed = trivy.package?.version;
    const fixedBy =
      os && trivy.package?.fixedIn
        ? trivy
        : [trivy, scout]
            .filter((f) => f.package?.fixedIn)
            .find(
              (f) =>
                f.package!.fixedIn ===
                lowestAbove(
                  [trivy, scout].map((x) => x.package?.fixedIn).filter((v): v is string => !!v),
                  installed,
                ),
            );
    const fixedIn = fixedBy?.package?.fixedIn;
    const paths = imagePaths(trivy.package?.ecosystem ?? '', trivy.package?.paths, scout.package?.paths);
    return {
      ...trivy,
      severity: rated.severity,
      score: rated.score ?? (rated === trivy ? scout : trivy).score,
      ...(trivy.package ? { package: { ...trivy.package, fixedIn, ...(paths ? { paths } : {}) } } : {}),
      fixable: !!fixedIn,
      fix: (fixedBy ?? trivy).fix,
      url: trivy.url ?? scout.url,
      details: join(
        'found by Docker Scout and Trivy',
        fixedBy === scout && os ? "the fixed version is Docker Scout's: the distribution's data names none" : undefined,
        trivy.details,
        scout.details?.split(' · ').find((d) => d.startsWith('affected: ')),
      ),
    };
  });
}

// ---------- front-end libraries (libraries.mts)

/** An advisory's ID in retire.js's signatures: its GHSA, else its first CVE, else the library and the range's end. */
const retireRule = (library: string, v: Vulnerability) =>
  v.identifiers?.githubID ??
  v.identifiers?.CVE?.[0] ??
  `retire/${library}/${(['issue', 'bug', 'pr', 'retid'] as const).map((k) => (v.identifiers?.[k] ? `${k}-${v.identifiers[k]}` : '')).find(Boolean) ?? `below-${v.below ?? 'any'}`}`;

/**
 * The version that fixes it: the range's end, but in the signatures' way of saying "the next major" ("below
 * 2.999.999", jQuery 1.x and 2.x at their end of life: 3.0.0) or "none yet" (999.999.999).
 */
export function retireFixed(below: string | undefined): string | undefined {
  if (!below) return undefined;
  const parts = below.split('.');
  const i = parts.findIndex((p) => /^9{3,}$/.test(p));
  if (i === -1) return below;
  if (i === 0 || !/^[0-9]+$/.test(parts[i - 1])) return undefined;
  return [...parts.slice(0, i - 1), String(Number(parts[i - 1]) + 1), ...parts.slice(i).map(() => '0')].join('.');
}

const RETIRE_SEVERITY: Record<string, Severity> = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };

/**
 * A finding per advisory of each vulnerable library: per copy (the file, so each copy is fixed or suppressed on its
 * own), or per script URL however many pages load it (the URL, without its scheme: one tag in a layout or the same
 * one in twenty pages, the same decision). A copy outside the tests and scripts folders is shipped with the site: a
 * production dependency.
 */
export function fromLibraries(found: Found[], areas?: Areas): SecurityFinding[] {
  const byId = new Map<string, { finding: SecurityFinding; pages: string[] }>();
  const sorted = [...found].sort((a, b) => byCodeUnit(a.file, b.file) || (a.line ?? 0) - (b.line ?? 0));
  for (const d of sorted) {
    // the version that clears every advisory of this copy: the one to move to, whichever advisory is read
    const ends = d.vulnerabilities.map((v) => retireFixed(v.below));
    const clearsAll = ends.every(Boolean) ? (ends as string[]).reduce((a, b) => (isAtOrAbove(a, b) ? a : b), '0') : undefined;
    for (const v of d.vulnerabilities) {
      const rule = retireRule(d.library, v);
      const url = d.url?.replace(/^(https?:)?\/\//i, '');
      const id = idOf('audit', `libraries\0${url ? `url\0${url}` : `file\0${d.file}`}\0${d.library}\0${d.version}\0${rule}`);
      const seen = byId.get(id);
      if (seen) {
        if (!seen.pages.includes(d.file)) seen.pages.push(d.file);
        continue;
      }
      const name = d.library;
      const fixedIn = retireFixed(v.below);
      const summary = v.identifiers?.summary?.replace(/\s+/g, ' ').trim();
      const short = summary && summary.length > 140 ? `${summary.slice(0, 137).replace(/\s+\S*$/, '')}…` : summary;
      const fileArea = areaOfFile(d.file, areas);
      const ghsa = v.identifiers?.githubID;
      const to = fixedIn ? `${name} ${clearsAll ?? fixedIn} or later` : undefined;
      const fix = !to
        ? `No fixed version of ${name} is known for this one: replace or remove the library, or accept the risk with a reason.`
        : d.url
          ? `Point the script tag at ${to} (now ${d.url}), with its integrity hash updated when it has one, then test the pages that load it.`
          : `Replace ${d.file} with ${to} (the same build: minified or not, the same plugins), from the library's release or npm, then test the pages that load it.`;
      byId.set(id, {
        pages: [d.file],
        finding: {
          id,
          check: 'audit',
          severity: RETIRE_SEVERITY[v.severity ?? ''] ?? 'medium',
          area: fileArea === 'tests' || fileArea === 'scripts' ? fileArea : 'prod-dependency',
          rule,
          title: `${name} ${d.version}: ${short ?? rule}`,
          location: d.line ? `${d.file}:${d.line}` : d.file,
          file: d.file,
          ...(d.line ? { line: d.line } : {}),
          package: { name: d.npmname ?? name, version: d.version, ecosystem: 'npm', ...(fixedIn ? { fixedIn } : {}) },
          fix,
          fixable: !!fixedIn,
          url: ghsa ? `https://github.com/advisories/${ghsa}` : v.info?.find((u) => /^https?:\/\//.test(u)),
          ...withCwe(v.cwe),
          ...withCve(v.identifiers?.CVE ?? []),
          details: [
            summary && summary !== short ? summary : '',
            d.url ? `loaded from ${d.url}` : `recognised by its ${d.how}`,
            `vulnerable ${v.atOrAbove && !/^0(\.0)*$/.test(v.atOrAbove) ? `from ${v.atOrAbove} ` : ''}${fixedIn ? `below ${fixedIn}` : 'in every version so far'}`,
          ]
            .filter(Boolean)
            .join(' · '),
        },
      });
    }
  }
  return [...byId.values()].map(({ finding, pages }) =>
    pages.length > 1 ? { ...finding, details: `${finding.details} · loaded by ${pages.length} pages: ${pages.join(', ')}` } : finding,
  );
}

// ---------- suppressions

export interface SuppressionCheck {
  /** findings still open */
  open: SecurityFinding[];
  suppressed: { finding: SecurityFinding; suppression: Suppression }[];
  /** entries that match no current finding (fixed since, or the finding changed): remove them */
  unused: Suppression[];
  expired: Suppression[];
  /** entries without a real reason: they don't apply */
  invalid: { suppression: Suppression; problem: string }[];
  /** "escalations", when given (applyEscalations) */
  escalations?: EscalationCheck;
}

export interface EscalationCheck {
  /** the valid entries, by finding ID, for findings there now (open or suppressed) */
  byId: Map<string, Escalation>;
  /** entries that match no current finding (fixed since, or the finding changed): remove them */
  unused: Escalation[];
  invalid: { escalation: Escalation; problem: string }[];
}

/** `checksRun`: an entry for a check that hasn't run isn't called unused, since its findings are unknown. */
export function applySuppressions(
  findings: SecurityFinding[],
  list: Suppression[],
  today: string,
  checksRun: Set<Check>,
): SuppressionCheck {
  const valid = new Map<string, Suppression>();
  const result: SuppressionCheck = { open: [], suppressed: [], unused: [], expired: [], invalid: [] };
  for (const s of list) {
    if (typeof s.id !== 'string' || !/^[a-z]+-[0-9a-f]{8}$/.test(s.id))
      result.invalid.push({ suppression: s, problem: 'not a finding ID' });
    else if (typeof s.reason !== 'string' || s.reason.trim().length < MIN_REASON)
      result.invalid.push({ suppression: s, problem: `the reason must explain why it's acceptable (at least ${MIN_REASON} characters)` });
    else if (s.expires && !/^\d{4}-\d{2}-\d{2}$/.test(s.expires))
      result.invalid.push({ suppression: s, problem: 'expires must be YYYY-MM-DD' });
    else if (s.expires && s.expires < today) result.expired.push(s);
    else valid.set(s.id, s);
  }
  const used = new Set<string>();
  for (const f of findings) {
    const s = valid.get(f.id);
    // a secret that must be rotated can't be suppressed: suppressing it would hide an exposure, not a false positive
    if (s && !f.rotate) {
      result.suppressed.push({ finding: f, suppression: s });
      used.add(s.id);
    } else result.open.push(f);
  }
  result.unused = [...valid.values()].filter((s) => !used.has(s.id) && checksRun.has(s.id.split('-')[0] as Check));
  return result;
}

/** `checksRun`: as for applySuppressions, an entry for a check that hasn't run isn't called unused. */
export function applyEscalations(findings: SecurityFinding[], list: Escalation[], checksRun: Set<Check>): EscalationCheck {
  const result: EscalationCheck = { byId: new Map(), unused: [], invalid: [] };
  const ids = new Set(findings.map((f) => f.id));
  for (const e of list) {
    if (typeof e.id !== 'string' || !/^[a-z]+-[0-9a-f]{8}$/.test(e.id)) result.invalid.push({ escalation: e, problem: 'not a finding ID' });
    else if (typeof e.action !== 'string' || e.action.trim().length < MIN_ACTION)
      result.invalid.push({ escalation: e, problem: `the action must say what a person has to do (at least ${MIN_ACTION} characters)` });
    else if (typeof e.since !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(e.since))
      result.invalid.push({ escalation: e, problem: 'since must be YYYY-MM-DD' });
    else if (e.owner !== undefined && (typeof e.owner !== 'string' || !e.owner.trim()))
      result.invalid.push({ escalation: e, problem: 'owner must be a name, a team or a role' });
    else if (ids.has(e.id)) result.byId.set(e.id, e);
    else if (checksRun.has(e.id.split('-')[0] as Check)) result.unused.push(e);
  }
  return result;
}

/** "escalated on 2026-12-17, waiting for the platform team: rotate the key" */
export const escalationText = (e: Escalation) =>
  `escalated on ${e.since}, waiting for ${e.owner?.trim() || 'a person'}: ${e.action.trim()}`;

/** One side of the board: the security findings, or the quality ones (isQuality). */
export type Side = Pick<SuppressionCheck, 'open' | 'suppressed'>;

export function sides(s: SuppressionCheck): { security: Side; quality: Side; licences: Side } {
  const side = (keep: (f: SecurityFinding) => boolean): Side => ({
    open: s.open.filter(keep),
    suppressed: s.suppressed.filter((x) => keep(x.finding)),
  });
  return { security: side(isSecurity), quality: side(isQuality), licences: side(isLicence) };
}

// ---------- code quality measures

/** Technical debt in SonarQube's 8-hour days: 45min, 5h 20min, 2d 3h. */
export function fmtDebt(minutes: number): string {
  const m = Math.round(minutes);
  if (m < 60) return `${m}min`;
  if (m < 480) return `${Math.floor(m / 60)}h${m % 60 ? ` ${m % 60}min` : ''}`;
  const h = Math.floor((m % 480) / 60);
  return `${Math.floor(m / 480)}d${h ? ` ${h}h` : ''}`;
}

export interface MeasureRow {
  label: string;
  value: string;
  /** A (best) to E, for a rating */
  rating?: string;
}

/** The measures both reports show, in their order; one missing from the server's answer is left out. */
export function measureRows(m: SonarMeasures, coverageReports?: CoverageReport[]): MeasureRow[] {
  const n = (x: number) => x.toLocaleString('en-GB');
  const rows: MeasureRow[] = [];
  if (m.ratings.maintainability)
    rows.push({ label: 'Maintainability rating', value: m.ratings.maintainability, rating: m.ratings.maintainability });
  if (m.ratings.reliability) rows.push({ label: 'Reliability rating', value: m.ratings.reliability, rating: m.ratings.reliability });
  if (m.ratings.security) rows.push({ label: 'Security rating', value: m.ratings.security, rating: m.ratings.security });
  if (m.ncloc !== undefined) {
    const languages = Object.entries(m.languages)
      .sort((a, b) => b[1] - a[1])
      .map(([l, x]) => `${l} ${n(x)}`)
      .join(' · ');
    rows.push({ label: 'Lines of code', value: `${n(m.ncloc)}${languages ? ` (${languages})` : ''}` });
  }
  if (m.functions !== undefined) rows.push({ label: 'Functions', value: n(m.functions) });
  const perFunction = (x: number) => (m.functions ? ` (${(x / m.functions).toFixed(1)} per function)` : '');
  if (m.complexity !== undefined) rows.push({ label: 'Cyclomatic complexity', value: `${n(m.complexity)}${perFunction(m.complexity)}` });
  if (m.cognitiveComplexity !== undefined)
    rows.push({ label: 'Cognitive complexity', value: `${n(m.cognitiveComplexity)}${perFunction(m.cognitiveComplexity)}` });
  if (m.duplicatedLinesDensity !== undefined)
    rows.push({
      label: 'Duplicated lines',
      value: `${m.duplicatedLinesDensity}%${m.duplicatedBlocks !== undefined ? ` (${n(m.duplicatedBlocks)} duplicated block(s))` : ''}`,
    });
  if (m.technicalDebtMinutes !== undefined)
    rows.push({
      label: 'Technical debt',
      value: `${fmtDebt(m.technicalDebtMinutes)}${m.debtRatio !== undefined ? ` (${m.debtRatio}% of the time to write the code)` : ''}`,
    });
  const coverage = coverageText(m, coverageReports);
  if (coverage) rows.push({ label: 'Coverage', value: coverage });
  return rows;
}

/** What the quality section says about itself, in both reports. */
/** What "known to be exploited" means, for the reports' banners. */
export const KEV_NOTE = "in CISA's catalogue of Known Exploited Vulnerabilities: attackers use them now, so fix these first";
export const QUALITY_NOTE =
  "Maintainability and reliability, from SonarQube and CodeQL's code-quality queries: these findings never decide the exit code (--fail-on and --baseline leave them out). SonarQube's security issues are with the security findings.";
export const MEASURES_NOTE = 'Ratings go from A (best) to E; technical debt is in 8-hour days.';
export const LICENCES_NOTE =
  'Production dependencies whose licence the policy in "licences" (scanboard.json) denies, or whose licence is unknown, found by audit: these findings never decide the exit code (--fail-on and --baseline leave them out).';

// ---------- new and fixed since each check's previous run (compared in changes.mts)

/** The IDs new since each check's previous run, across these results. */
export function newIds(results: Partial<Record<Check, CheckResult>>): Set<string> {
  return new Set(Object.values(results).flatMap((r) => r.changes?.new ?? []));
}

/** What each check fixed since its previous run, with when that was. */
export function fixedSince(results: Partial<Record<Check, CheckResult>>): { finding: FindingBrief; since: Changes['since'] }[] {
  return CHECKS.flatMap((c) => (results[c]?.changes?.fixed ?? []).map((finding) => ({ finding, since: results[c]!.changes!.since })));
}

/** "2 new · 3 fixed since 02/12/2026, 15:10 (4ae2715)", or nothing on a check's first run. */
export function changesLine(c: Changes | undefined): string {
  if (!c) return '';
  const parts = [`${c.new.length} new`, c.fixed ? `${c.fixed.length} fixed` : 'fixed unknown (a partial run)'];
  return `${parts.join(' · ')} since ${new Date(c.since.ranAt).toLocaleString('en-GB')}${c.since.commit ? ` (${c.since.commit}${c.since.dirty ? '+' : ''})` : ''}`;
}

// ---------- ordering

const AREA_RANK: Area[] = ['app', 'prod-dependency', 'image', 'git-history', 'config', 'scripts', 'dev-dependency', 'tests'];

/**
 * Most urgent first: severity; then what is known to be exploited (KEV); then where (what the running app exposes
 * before dev tooling); then how likely an exploit is (EPSS); then the score.
 */
export function byPriority(a: SecurityFinding, b: SecurityFinding): number {
  return (
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
    Number(!!b.kev) - Number(!!a.kev) ||
    AREA_RANK.indexOf(a.area) - AREA_RANK.indexOf(b.area) ||
    (b.epss?.score ?? 0) - (a.epss?.score ?? 0) ||
    (b.score ?? 0) - (a.score ?? 0) ||
    a.location.localeCompare(b.location)
  );
}

// ---------- Markdown report

type CheckNames = {
  label: string;
  tool: string;
};

export const CHECK_NAMES: Record<Check, CheckNames> = {
  audit: { label: 'dependency audit', tool: 'dependency audit' },
  eol: { label: 'end of life', tool: 'end of life' },
  image: { label: 'container image', tool: 'container image' },
  secrets: { label: 'secrets scan', tool: 'gitleaks' },
  iac: { label: 'IaC', tool: 'Trivy' },
  semgrep: { label: 'code pattern analysis', tool: 'Semgrep' },
  codeql: { label: 'semantic data-flow analysis', tool: 'CodeQL' },
  sonarqube: { label: 'code security & quality', tool: 'SonarQube' },
};
const SEVERITY_ICON: Record<Severity, string> = { critical: '🟥', high: '🟧', medium: '🟨', low: '🟦', note: '⬜' };

export const mdEscape = (s: string) =>
  s
    .replace(/([\\`*_[\]|])/g, '\\$1')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\r?\n/g, ' ');
const code = (s: string) => `\`${s.replace(/`/g, "'")}\``;

export function fmtMs(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  if (ms < 59_950) return `${(ms / 1000).toFixed(1)}s`;
  const s = Math.round(ms / 1000); // round once: 119.6 s is 2m 0s, not 1m 60s
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

export interface ReportContext {
  generatedAt: number;
  commit?: string;
  dirty?: boolean;
  branch?: string;
  /** path from the report's folder to the repository root, for file links */
  rootFromReport: string;
  /** checks running right now, with when each started (ms) */
  running?: Partial<Record<Check, number>>;
  /** the checks the report covers, in the standard order (default all): the configured ones, and any named or running */
  checks?: readonly Check[];
}

/** A link to the file and line when it exists in the working tree, else the location as code. */
function whereMd(f: SecurityFinding, ctx: ReportContext): string {
  if (!f.file) return code(f.location);
  return `[${mdEscape(f.location)}](${encodeURI(`${ctx.rootFromReport}/${f.file}`)}${f.line ? `#L${f.line}` : ''})`;
}
const fileMd = (file: string, ctx: ReportContext) => `[${mdEscape(file)}](${encodeURI(`${ctx.rootFromReport}/${file}`)})`;

/** 🟥 1 critical · 🟧 2 high · … */
const severityLine = (list: SecurityFinding[]) =>
  SEVERITIES.map((sev) => `${SEVERITY_ICON[sev]} ${list.filter((f) => f.severity === sev).length} ${sev}`).join(' · ');

/** Open findings as a table, then their details under `<h> Details`, one `<h># <id>` each (the table links to them). */
function findingsMd(
  list: SecurityFinding[],
  fresh: Set<string>,
  ctx: ReportContext,
  h: string,
  escalated: Map<string, Escalation>,
): string[] {
  const md = ['| ID | Severity | Check | Area | Issue | Where |', '|---|---|---|---|---|---|'];
  const marks = (f: SecurityFinding) => `${fresh.has(f.id) ? ' 🆕' : ''}${f.kev ? ' 🔥' : ''}${escalated.has(f.id) ? ' 👤' : ''}`;
  for (const f of list)
    md.push(
      `| [${f.id}](#${f.id})${marks(f)} | ${SEVERITY_ICON[f.severity]} ${f.severity}${f.score !== undefined ? ` ${f.score.toFixed(1)}` : ''} | ${CHECK_NAMES[f.check].label} | ${f.area} | ${mdEscape(f.title)} | ${whereMd(f, ctx)} |`,
    );
  md.push('', `${h} Details`);
  for (const f of list) {
    md.push('', `${h}# ${f.id}${marks(f)}`, '');
    md.push(`- **${mdEscape(f.title)}** (${code(f.rule)}, ${CHECK_NAMES[f.check].label})`);
    md.push(`- **Where:** ${whereMd(f, ctx)} · area ${f.area}`);
    if (f.package)
      md.push(
        `- **Package:** ${f.package.ecosystem} ${code(`${f.package.name}@${f.package.version}`)}${f.licence ? '' : f.package.fixedIn ? `, fixed in ${code(f.package.fixedIn)}` : ', no fix yet'}`,
      );
    const exploit = exploitText(f);
    if (exploit) md.push(`- **Exploitation:** ${mdEscape(exploit)}`);
    const e = escalated.get(f.id);
    if (e) md.push(`- **Escalated:** ${mdEscape(escalationText(e).replace(/^escalated /, ''))}`);
    if (f.details) md.push(`- **Details:** ${mdEscape(f.details)}`);
    md.push(`- **Fix:** ${mdEscape(f.fix)}`);
    if (f.url) md.push(`- **More:** ${f.url}`);
  }
  return md;
}

function checkStatus(r: CheckResult | undefined, open: number): string {
  if (!r) return '— not run yet';
  if (r.status === 'skipped') return `⏭ skipped: ${mdEscape(r.reason ?? '')}`;
  if (r.status === 'error') return `⚠️ failed: ${mdEscape(r.reason ?? '')}`;
  const result = r.findings.length
    ? `❌ ${open} open${open < r.findings.length ? ` (${r.findings.length - open} suppressed)` : ''}`
    : '✅ clean';
  const changes = r.changes ? `<br>${mdEscape(changesLine(r.changes))}` : '';
  // a partial result: what couldn't be checked (one project of several)
  return `${result}${changes}${r.reason ? `<br>⚠️ ${mdEscape(r.reason)}` : ''}`;
}

export function renderReport(results: Partial<Record<Check, CheckResult>>, s: SuppressionCheck, ctx: ReportContext): string {
  const date = (t: number) => new Date(t).toLocaleString('en-GB');
  const md: string[] = ['# Security report', ''];
  md.push(`- **Generated:** ${date(ctx.generatedAt)}`);
  const running = CHECKS.filter((c) => ctx.running?.[c] !== undefined);
  if (running.length)
    md.push(
      `- **⏳ Running:** ${running.map((c) => CHECK_NAMES[c].label).join(', ')}. This report is rewritten as each one finishes; until then their rows show the previous result.`,
    );
  if (ctx.commit)
    md.push(`- **Working tree:** ${ctx.branch ? `${code(ctx.branch)} at ` : ''}${ctx.commit}${ctx.dirty ? ' + uncommitted changes' : ''}`);
  md.push(
    '- **Machine-readable:** [findings.json](findings.json) (the same findings, for scripts and the scanboard-fix skill)',
    '',
    '## Checks',
    '',
    '| Check | Scanned | Result | Ran | Commit | Time | Tool report |',
    '|---|---|---|---|---|---|---|',
  );
  for (const c of ctx.checks ?? CHECKS) {
    const r = results[c];
    const open = s.open.filter((f) => f.check === c).length;
    const stale = r?.commit && ctx.commit && (r.commit !== ctx.commit || r.dirty !== ctx.dirty) ? ' ⚠️' : '';
    md.push(
      `| ${CHECK_NAMES[c].label} | ${r ? mdEscape(r.target) : '—'} | ${checkStatus(r, open)} | ${r ? date(r.ranAt) : '—'}${ctx.running?.[c] !== undefined ? `<br>⏳ running since ${new Date(ctx.running[c]).toLocaleTimeString('en-GB', { hour12: false })}` : ''} | ${r?.commit ? `${r.commit}${r.dirty ? '+' : ''}${stale}` : '—'} | ${r ? fmtMs(r.ms) : '—'} | ${r?.report ? `[${mdEscape(r.report.split('/').pop()!)}](${encodeURI(`${ctx.rootFromReport}/${r.report}`)})` : '—'} |`,
    );
  }
  md.push('', 'A ⚠️ next to the commit: that check ran on another state of the code than the current one. Re-run it before relying on it.');

  const fresh = newIds(results);
  const { security, quality, licences } = sides(s);
  const escalated = s.escalations?.byId ?? new Map<string, Escalation>();
  const freshOpen = security.open.filter((f) => fresh.has(f.id)).length;
  md.push('', `## Open findings (${security.open.length}${freshOpen ? `, ${freshOpen} new` : ''})`, '');
  if (freshOpen) md.push("🆕 marks a finding new since its check's previous run.", '');
  if (!security.open.length) md.push('None.');
  else {
    const rotate = security.open.filter((f) => f.rotate).length;
    md.push(severityLine(security.open), '');
    if (rotate)
      md.push(`**🔑 ${rotate} secret(s) to rotate:** the key's owner must revoke and replace it; deleting the copy is not enough.`, '');
    const exploited = security.open.filter((f) => f.kev).length;
    if (exploited) md.push(`**🔥 ${exploited} known to be exploited** (${KEV_NOTE}).`, '');
    const waiting = security.open.filter((f) => escalated.has(f.id)).length;
    if (waiting) md.push(`**👤 ${waiting} escalated**, waiting for a person (see Escalated, below).`, '');
    md.push(...findingsMd(security.open, fresh, ctx, '###', escalated));
  }

  // what waits for a person, open or suppressed (a fix not released yet), security or quality
  const waiting = [...s.open, ...s.suppressed.map((x) => x.finding)].filter((f) => escalated.has(f.id));
  if (waiting.length) {
    md.push('', `## Escalated (${waiting.length})`, '', 'Waiting for a person, in `"escalations"` in `scanboard.json`:', '');
    md.push('| ID | Issue | Owner | Since | Action | Status |', '|---|---|---|---|---|---|');
    for (const f of waiting) {
      const e = escalated.get(f.id)!;
      const status = s.suppressed.some((x) => x.finding.id === f.id) ? 'suppressed' : 'open';
      md.push(`| ${f.id} | ${mdEscape(f.title)} | ${e.owner ? mdEscape(e.owner) : '—'} | ${e.since} | ${mdEscape(e.action)} | ${status} |`);
    }
  }

  // code quality: once a quality check has measured something, or has findings (open or suppressed)
  const measured = (ctx.checks ?? CHECKS).filter((c) => isQualityCheck(c) && results[c]?.quality);
  if (measured.length || quality.open.length || quality.suppressed.length) {
    md.push('', '## Code quality', '', QUALITY_NOTE);
    for (const c of measured) {
      const q = results[c]!.quality!;
      md.push('', `### Measures (${CHECK_NAMES[c].label})`, '', '| Measure | Value |', '|---|---|');
      for (const r of measureRows(q.measures, q.coverageReports)) md.push(`| ${r.label} | ${mdEscape(r.value)} |`);
      md.push('', MEASURES_NOTE);
      const files = (title: string, column: string, list: SonarFileMeasure[]) => {
        if (!list.length) return;
        md.push('', `**${title}**`, '', `| File | ${column} |`, '|---|---|');
        for (const x of list) md.push(`| ${fileMd(x.file, ctx)} | ${x.value.toLocaleString('en-GB')} |`);
      };
      files('Most complex files', 'Cognitive complexity', q.mostComplex);
      files('Most duplicated files', 'Duplicated lines', q.mostDuplicated);
    }
    const freshQuality = quality.open.filter((f) => fresh.has(f.id)).length;
    md.push('', `### Open quality findings (${quality.open.length}${freshQuality ? `, ${freshQuality} new` : ''})`, '');
    if (freshQuality && !freshOpen) md.push("🆕 marks a finding new since its check's previous run.", '');
    if (!quality.open.length) md.push('None.');
    else md.push(severityLine(quality.open), '', ...findingsMd(quality.open, fresh, ctx, '####', escalated));
  }

  // licences: once the policy found something (open or suppressed)
  if (licences.open.length || licences.suppressed.length) {
    const freshLicences = licences.open.filter((f) => fresh.has(f.id)).length;
    md.push('', `## Licences (${licences.open.length}${freshLicences ? `, ${freshLicences} new` : ''})`, '', LICENCES_NOTE, '');
    if (!licences.open.length) md.push('None open.');
    else md.push(severityLine(licences.open), '', ...findingsMd(licences.open, fresh, ctx, '###', escalated));
  }

  const fixed = fixedSince(results);
  if (fixed.length) {
    md.push('', `## Fixed since the previous run (${fixed.length})`, '', "Found by the check's previous run, gone now:", '');
    md.push('| ID | Severity | Check | Issue | Where | Previous run |', '|---|---|---|---|---|---|');
    for (const { finding: f, since } of fixed)
      md.push(
        `| ${f.id} | ${SEVERITY_ICON[f.severity]} ${f.severity} | ${CHECK_NAMES[f.check].label} | ${mdEscape(f.title)} | ${code(f.location)} | ${date(since.ranAt)}${since.commit ? ` (${since.commit}${since.dirty ? '+' : ''})` : ''} |`,
      );
  }

  if (s.suppressed.length) {
    md.push('', `## Suppressed (${s.suppressed.length})`, '', 'Accepted on purpose, in `"suppressions"` in `scanboard.json`:', '');
    md.push('| ID | Issue | Where | Reason | Expires |', '|---|---|---|---|---|');
    for (const { finding: f, suppression: x } of s.suppressed)
      md.push(`| ${f.id} | ${mdEscape(f.title)} | ${whereMd(f, ctx)} | ${mdEscape(x.reason)} | ${x.expires ?? '—'} |`);
  }
  const problems = [
    ...s.unused.map((x) => `- ${code(x.id)}: matches no current finding (fixed, or the code changed): remove it`),
    ...s.expired.map((x) => `- ${code(x.id)}: expired on ${x.expires}: the finding is open again`),
    ...s.invalid.map((x) => `- ${code(String(x.suppression.id))}: ignored, ${x.problem}`),
    ...(s.escalations?.unused ?? []).map(
      (x) => `- ${code(x.id)} (escalation): matches no current finding (fixed, or the code changed): remove it`,
    ),
    ...(s.escalations?.invalid ?? []).map((x) => `- ${code(String(x.escalation.id))} (escalation): ignored, ${x.problem}`),
  ];
  if (problems.length) md.push('', '## Problems in scanboard.json', '', ...problems);
  md.push('');
  return md.join('\n');
}
