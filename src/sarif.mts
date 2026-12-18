/**
 * The findings as SARIF 2.1.0 (<dataDir>/security/findings.sarif), for GitHub code scanning, editors with a SARIF
 * viewer, or another tool: a run with tool "scanboard" for the security findings, open and suppressed (with their reason
 * as an external suppression), and one per check that has quality findings (tool "SonarQube" or "CodeQL", rules
 * tagged "quality", no security-severity), so a viewer can tell them apart. Pure, tested in test/changes.test.ts.
 *
 * - The finding ID is the result's partial fingerprint (`scanboard/v1`), so a viewer follows a finding across runs as
 *   scanboard does.
 * - The rule is the tool's (js/xss, GHSA-…, a gitleaks rule), with GitHub's `security-severity` from the score, or
 *   from the severity when there's no score.
 * - A finding with a file has its location (relative to the repository root, `%SRCROOT%`). Dependency and image
 *   findings have none: SARIF allows that, but GitHub code scanning shows only results with a location.
 */
import {
  CHECK_NAMES,
  CHECKS,
  isLicence,
  isQuality,
  isSecurity,
  type Check,
  type SecurityFinding,
  type Severity,
  type SuppressionCheck,
} from './findings.mjs';
import { owaspOf } from './owasp.mjs';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  note: 'note',
};
/** GitHub buckets security-severity: over 9 critical, 7–8.9 high, 4–6.9 medium, under 4 low */
const SCORE: Record<Severity, number> = { critical: 9.5, high: 8, medium: 5.5, low: 3, note: 0.1 };

/** GitHub's problem.severity, for a rule that isn't a security one */
const PROBLEM: Record<Severity, 'error' | 'warning' | 'recommendation'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'recommendation',
  note: 'recommendation',
};

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: SarifRun[];
}
interface SarifRun {
  tool: { driver: { name: string; version?: string; informationUri: string; rules: SarifRule[] } };
  originalUriBaseIds: Record<string, { description: { text: string } }>;
  results: SarifResult[];
}
interface SarifRule {
  id: string;
  shortDescription: { text: string };
  helpUri?: string;
  properties: { 'security-severity'?: string; 'problem.severity'?: string; tags: string[] };
}
interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations?: { physicalLocation: { artifactLocation: { uri: string; uriBaseId: string }; region?: { startLine: number } } }[];
  partialFingerprints: { 'scanboard/v1': string };
  suppressions?: { kind: 'external'; status: 'accepted'; justification: string }[];
  properties: Record<string, unknown>;
}

const webUrl = (u: string | undefined) => (u && /^https?:\/\//i.test(u) ? u : undefined);

type Entry = { f: SecurityFinding; reason?: string };

const INFO_URI: Partial<Record<Check, string>> = {
  image: 'https://trivy.dev/',
  iac: 'https://trivy.dev/',
  sonarqube: 'https://www.sonarsource.com/products/sonarqube/',
  codeql: 'https://codeql.github.com/',
};

/**
 * `tools`: each check's tool, as its result names it ("SonarQube 26.12.0.136340"), for its quality run's version.
 */
export function toSarif(s: SuppressionCheck, version: string, tools: Partial<Record<Check, string>> = {}): SarifLog {
  const all: Entry[] = [...s.open.map((f) => ({ f })), ...s.suppressed.map((x) => ({ f: x.finding, reason: x.suppression.reason }))];
  const runs = [
    run(
      all.filter((e) => isSecurity(e.f)),
      { name: 'scanboard', version, informationUri: 'https://github.com/websolutespa/scanboard' },
    ),
  ];
  for (const c of CHECKS) {
    const mine = all.filter((e) => e.f.check === c && isQuality(e.f));
    const licences = all.filter((e) => e.f.check === c && isLicence(e.f));
    if (licences.length)
      runs.push(run(licences, { name: 'scanboard licences', version, informationUri: 'https://github.com/websolutespa/scanboard' }));
    const toolName = CHECK_NAMES[c].tool;
    const tool = tools[c];
    if (mine.length)
      runs.push(
        run(mine, {
          name: toolName,
          version: tool?.startsWith(`${toolName} `) ? tool.slice(toolName.length + 1) : undefined,
          informationUri: INFO_URI[c] ?? 'https://github.com/websolutespa/scanboard',
        }),
      );
  }
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs };
}

const cweTags = (f: SecurityFinding) => (f.cwe ?? []).map((c) => `external/cwe/cwe-${c.slice(4).padStart(3, '0')}`);
/** The OWASP Top 10:2025 category, the edition in the tag: owasp-top10-2025/a05 */
const owaspTags = (f: SecurityFinding) => {
  const o = owaspOf(f);
  return o ? [`owasp-top10-2025/${o.slice(0, 3).toLowerCase()}`] : [];
};

function run(all: Entry[], driver: { name: string; version?: string; informationUri: string }): SarifRun {
  const rules: SarifRule[] = [];
  const index = new Map<string, number>();
  for (const { f } of all) {
    if (index.has(f.rule)) continue;
    index.set(f.rule, rules.length);
    rules.push({
      id: f.rule,
      shortDescription: { text: f.title },
      helpUri: webUrl(f.url),
      // GitHub's convention for weaknesses: external/cwe/cwe-079
      properties: isLicence(f)
        ? { 'problem.severity': PROBLEM[f.severity], tags: ['licence', f.check] }
        : isQuality(f)
          ? { 'problem.severity': PROBLEM[f.severity], tags: ['quality', f.check, ...cweTags(f)] }
          : { 'security-severity': (f.score ?? SCORE[f.severity]).toFixed(1), tags: ['security', f.check, ...cweTags(f), ...owaspTags(f)] },
    });
  }
  const results = all.map(({ f, reason }): SarifResult => ({
    ruleId: f.rule,
    ruleIndex: index.get(f.rule)!,
    level: LEVEL[f.severity],
    message: { text: `${f.title} (${f.location}). Fix: ${f.fix}` },
    locations: f.file
      ? [
          {
            physicalLocation: {
              artifactLocation: { uri: f.file.replace(/\\/g, '/'), uriBaseId: '%SRCROOT%' },
              region: f.line ? { startLine: f.line } : undefined,
            },
          },
        ]
      : undefined,
    partialFingerprints: { 'scanboard/v1': f.id },
    suppressions: reason !== undefined ? [{ kind: 'external', status: 'accepted', justification: reason }] : undefined,
    properties: {
      id: f.id,
      check: CHECK_NAMES[f.check].label,
      severity: f.severity,
      area: f.area,
      location: f.location,
      ...(f.package ? { package: f.package } : {}),
      ...(f.rotate ? { rotate: true } : {}),
      ...(f.cve ? { cve: f.cve } : {}),
      ...(f.kev ? { kev: f.kev } : {}),
      ...(f.epss ? { epss: f.epss } : {}),
    },
  }));
  return {
    tool: { driver: { ...driver, rules } },
    originalUriBaseIds: { '%SRCROOT%': { description: { text: 'The repository root' } } },
    results,
  };
}
