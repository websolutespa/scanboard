/**
 * The document a scan and `scanboard assessment` write (assessment-write.mts): a vulnerability assessment report for
 * the people who don't read report.html (owners, clients, auditors), from findings.json, laid out as the OWASP Web
 * Security Testing Guide's reporting chapter suggests: an introduction (document control, scope, limitations, timeline,
 * disclaimer), an
 * executive summary, the findings (a summary table, then each in detail, the accepted risks, what was resolved), code
 * quality when it was measured, and appendices (methodology, the risk scale, OWASP Top 10:2025 coverage, the files).
 *
 * A finding of this document is a vulnerability: one component and its advisories, or one rule and the places it
 * matched (as report.html groups them). Its reference (F-01…) is this document's; it lists the scanboard IDs it
 * covers, which suppressions and commits use. Everything is generated from the results: there is no text to write.
 *
 * The content is built once as blocks (headings, paragraphs, tables, lists), then rendered as HTML (one self-contained
 * A4 page: no script, a Content-Security-Policy that allows only its own style) and as Markdown. Every value comes from
 * the scanners, so none of it is trusted: the HTML escapes it all (report-html.mts's `html`), links are http(s) only.
 * Pure: tested in test/assessment.test.ts.
 */
import { createHash } from 'node:crypto';
import {
  byPriority,
  CHECK_NAMES,
  isSecurity,
  MEASURES_NOTE,
  measureRows,
  mdEscape,
  SEVERITIES,
  type Area,
  type Check,
  type CheckResult,
  type FindingBrief,
  type QualityMeasures,
  type SecurityFinding,
  type Severity,
  type Escalation,
  type Suppression,
} from './findings.mjs';
import { BASE_REFRESH_RULE, clearedBy } from './base-image.mjs';
import { epssText, kevText, type Epss } from './exploit.mjs';
import { BRAND_HTML, ICON_DATA_URL } from './icon.mjs';
import { compareVersions } from './osv.mjs';
import { cweUrl, OWASP_TOP10, owaspCategory, owaspOf } from './owasp.mjs';
import { esc, html, Raw, webUrl } from './report-html.mjs';

// ---------- what it reads: findings.json (run.mts writes it)

/** a finding as findings.json has it: `escalation` when it waits for a person ("escalations" in scanboard.json) */
export type Entry = SecurityFinding & { new?: boolean; escalation?: Escalation };

export interface CheckEntry {
  check: Check;
  status: CheckResult['status'] | 'not-run';
  reason?: string;
  target?: string;
  /** ISO time */
  ranAt?: string;
  ms?: number;
  tool?: string;
  report?: string;
  findings?: number;
  quality?: QualityMeasures;
}

export interface FindingsFile {
  generatedAt: string;
  commit?: string;
  dirty?: boolean;
  branch?: string;
  checks: CheckEntry[];
  open: Entry[];
  quality?: Entry[];
  /** licence findings (audit, against "licences"): kept apart, as quality ones are */
  licences?: Entry[];
  suppressed?: (Entry & { suppression: Suppression })[];
  fixed?: (FindingBrief & { since: { ranAt: string; commit?: string } })[];
}

/** A findings.json, or why it isn't one (an older or broken file never reads as "no findings"). */
export function checkFindingsFile(data: unknown): FindingsFile | string {
  if (typeof data !== 'object' || data === null || Array.isArray(data)) return 'not a JSON object';
  const d = data as Partial<FindingsFile>;
  if (typeof d.generatedAt !== 'string') return 'no generatedAt';
  if (!Array.isArray(d.checks)) return 'no checks list';
  if (!Array.isArray(d.open)) return 'no open list';
  return d as FindingsFile;
}

export interface AssessmentContext {
  /** the repository's name: its folder */
  project: string;
  /** scanboard's version */
  version: string;
  generatedAt: number;
  projects: { type: string; path: string }[];
  /** the images the image check read (the image secret scan reads them too) */
  images?: string[];
  /** the folder of findings.json, from the repository root: .scanboard/security */
  outDir: string;
}

// ---------- the vulnerabilities: findings grouped

export const RISK_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  note: 'Informational',
};

export const AREA_LABEL: Record<Area, string> = {
  app: 'application code',
  scripts: 'scripts',
  tests: 'tests',
  config: 'configuration',
  'prod-dependency': 'production dependency',
  'dev-dependency': 'development dependency',
  image: 'container image',
  'git-history': 'git history',
};

/** What runs or ships: a finding here is exposed; the others (tests, scripts, dev dependencies) reach developers only. */
export const EXPOSED: readonly Area[] = ['app', 'config', 'prod-dependency', 'image', 'git-history'];
const isExposed = (f: { area: Area }) => EXPOSED.includes(f.area);

export interface Issue {
  /** this document's reference: F-01 */
  ref: string;
  title: string;
  /** the highest of its findings' */
  risk: Severity;
  score?: number;
  check: Check;
  /** a component's advisories, or a rule's places */
  kind: 'component' | 'code';
  rule?: string;
  url?: string;
  /** its OWASP Top 10:2025 category: A05:2025 */
  category?: string;
  cwe: string[];
  /** most urgent first */
  findings: Entry[];
  areas: Area[];
  files: number;
  fresh: number;
  /** its findings in CISA's catalogue of Known Exploited Vulnerabilities, most urgent first */
  exploited: Entry[];
  /** the highest EPSS of its findings */
  epss?: Epss;
  remediation: string;
}

const keyOf = (f: Entry) =>
  f.package && f.check !== 'eol'
    ? `component\0${f.check}\0${f.package.ecosystem}\0${f.package.name}\0${f.package.version}`
    : `rule\0${f.check}\0${f.rule}`;

const rank = (s: Severity) => SEVERITIES.indexOf(s);

/** The open security findings as vulnerabilities, most urgent first, numbered F-01… */
export function issuesOf(open: Entry[]): Issue[] {
  const groups = new Map<string, Entry[]>();
  for (const f of [...open].sort(byPriority)) {
    const key = keyOf(f);
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  const issues = [...groups.values()].map((list): Omit<Issue, 'ref'> => {
    const first = list[0];
    const component = !!first.package && first.check !== 'eol';
    const cwe = [...new Set(list.flatMap((f) => f.cwe ?? []))];
    const scores = list.map((f) => f.score).filter((s): s is number => s !== undefined);
    return {
      title:
        component && list.length > 1
          ? `${first.package!.name} ${first.package!.version}: ${list.length} known vulnerabilities`
          : first.title,
      risk: first.severity,
      score: scores.length ? Math.max(...scores) : undefined,
      check: first.check,
      kind: component ? 'component' : 'code',
      rule: component ? undefined : first.rule,
      url: component && list.length > 1 ? undefined : first.url,
      category: owaspOf({ check: first.check, cwe }),
      cwe,
      findings: list,
      areas: [...new Set(list.map((f) => f.area))],
      files: new Set(list.map((f) => f.file ?? f.location)).size,
      fresh: list.filter((f) => f.new).length,
      exploited: list.filter((f) => f.kev),
      epss: list
        .map((f) => f.epss)
        .filter((e): e is Epss => !!e)
        .sort((a, b) => b.score - a.score)[0],
      remediation: remediationOf(list, component),
    };
  });
  issues.sort(
    (a, b) =>
      rank(a.risk) - rank(b.risk) ||
      Number(!!b.exploited.length) - Number(!!a.exploited.length) ||
      Number(isExposed(b.findings[0])) - Number(isExposed(a.findings[0])) ||
      b.findings.length - a.findings.length ||
      byPriority(a.findings[0], b.findings[0]),
  );
  const width = Math.max(2, String(issues.length).length);
  return issues.map((x, i) => ({ ref: `F-${String(i + 1).padStart(width, '0')}`, ...x }));
}

/**
 * A rule's fix, the same for each place; a component's, the fix of the advisory that needs the highest version, which
 * then fixes them all (said so) when every advisory names a plain fixed version.
 */
function remediationOf(list: Entry[], component: boolean): string {
  // a secret that left the repository must be rotated: that fix, not the one for a copy never committed
  if (!component || list.length === 1) return (list.find((f) => f.rotate) ?? list[0]).fix;
  const fixed = list.map((f) => f.package?.fixedIn);
  // one version each; an advisory with copies in several ranges has a fix per range ("6.0.6, 7.0.5")
  const plain = fixed.filter((v): v is string => !!v && /^\d[\w.+-]*$/.test(v));
  const perRange = fixed.some((v) => v?.includes(', '));
  if (!plain.length) return list[0].fix;
  const highest = plain.reduce((a, b) => (compareVersions(a, b) >= 0 ? a : b));
  const by = list.find((f) => f.package?.fixedIn === highest)!;
  return plain.length === list.length
    ? `${by.fix} Version ${highest} fixes all ${list.length} known vulnerabilities.`
    : perRange
      ? `${by.fix} Some advisories need a fix per installed version: see each one below.`
      : `${by.fix} Some advisories have no fixed version yet: see each one below.`;
}

/**
 * The key recommendations: the five most urgent actions. A rebuild on today's base image (base-image.mts) is a note,
 * but one action that clears many findings: it ranks as the most urgent finding it clears, and the vulnerabilities it
 * clears entirely aren't listed again. Other notes aren't recommendations.
 */
export function recommendations(issues: Issue[]): { issue: Issue; risk: Severity }[] {
  const byId = new Map(issues.flatMap((x) => x.findings.map((f) => [f.id, f] as const)));
  const rebuilds = issues
    .filter((x) => x.findings[0].rule === BASE_REFRESH_RULE)
    .map((issue) => {
      const cleared = issue.findings.flatMap(clearedBy).filter((id) => byId.has(id));
      const risk = SEVERITIES.find((s) => cleared.some((id) => byId.get(id)!.severity === s));
      return { issue, cleared, risk };
    })
    .filter((x): x is { issue: Issue; cleared: string[]; risk: Severity } => !!x.risk);
  const cleared = new Set(rebuilds.flatMap((x) => x.cleared));
  const others = issues
    .filter((x) => x.risk !== 'note' && !x.findings.every((f) => cleared.has(f.id)))
    .map((issue) => ({ issue, risk: issue.risk }));
  // a rebuild first among the same risk: it clears more than one
  return [...rebuilds.map(({ issue, risk }) => ({ issue, risk })), ...others].sort((a, b) => rank(a.risk) - rank(b.risk)).slice(0, 5);
}

// ---------- the overall risk

export interface Posture {
  /** the highest risk of the exposed findings; low when only developers are exposed; none without open findings */
  risk?: Severity;
  exposed: number;
  internal: number;
  /** checks that didn't complete: the results are partial */
  incomplete: CheckEntry[];
}

export function postureOf(open: Entry[], checks: CheckEntry[]): Posture {
  const exposed = open.filter(isExposed);
  const worst = SEVERITIES.find((s) => exposed.some((f) => f.severity === s));
  const internal = open.length - exposed.length;
  const risk = worst ?? (internal ? (open.some((f) => rank(f.severity) <= rank('low')) ? 'low' : 'note') : undefined);
  return { risk, exposed: exposed.length, internal, incomplete: checks.filter((c) => c.status !== 'clean' && c.status !== 'findings') };
}

// ---------- the document, as blocks

type Inline =
  | string
  | Inline[]
  | { code: string }
  | { link: Inline; href: string | undefined }
  | { strong: Inline }
  | { risk: Severity }
  | { tag: string };

type Block =
  | { h: 1 | 2 | 3 | 4; text: string; id?: string }
  | { p: Inline; muted?: boolean }
  | { ul: Inline[]; ordered?: boolean }
  | { table: { head: string[]; rows: Inline[][]; numeric?: number[]; nowrap?: number[] } }
  | { facts: [string, Inline][] }
  | { pageBreak: true };

const risk = (s: Severity): Inline => ({ risk: s });
const code = (s: string): Inline => ({ code: s });
const link = (text: Inline, href: string | undefined): Inline => ({ link: text, href });
const cweLinks = (cwe: string[]): Inline => cwe.flatMap((c, i) => [i ? ', ' : '', link(c, cweUrl(c))]);
const categoryInline = (id: string | undefined): Inline => {
  const c = owaspCategory(id);
  return c ? link(`${c.id} ${c.name}`, c.url) : 'not mapped';
};
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

const dateOf = (t: number | string) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
const timeOf = (t: number | string) => `${dateOf(t)}, ${new Date(t).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`;

const STATUS_LABEL: Record<CheckEntry['status'], string> = {
  clean: 'completed: nothing found',
  findings: 'completed',
  skipped: 'skipped',
  error: 'failed',
  'not-run': 'not run',
};

const METHOD: Record<Check, string> = {
  audit:
    "Known vulnerabilities in each project's dependencies, from its package manager's audit (npm, pnpm, yarn, bun, pip-audit with OSV, dotnet list package, composer audit), production and development dependencies told apart; and each node project's install posture: whether every dependency's install scripts run, whether a minimum release age is set, and dependencies from git, a tarball URL or an unconfigured registry, or without an integrity hash. Front-end libraries no lockfile lists (a jQuery copied into the site, a library a page loads from a CDN), recognised by retire.js's signatures. A WordPress site's core, plugins and themes are listed but not checked: no vulnerability feed for them yet.",
  eol: "Runtimes, frameworks and images past or near their end of life (endoflife.date), as the projects, the Dockerfiles, the Compose files, the Kubernetes manifests and the Helm values pin them; WordPress core also when behind its release line's latest version, which carries that line's security fixes.",
  image:
    "Docker Scout and Trivy: known vulnerabilities in the operating system and application packages of the container image as built, the two scanners' findings as one list.",
  iac: 'Trivy: misconfigurations in the infrastructure as code (Dockerfiles, Kubernetes manifests, Helm charts, Terraform, CloudFormation, Azure ARM templates, Ansible), with the checks built into Trivy.',
  secrets:
    "gitleaks: secrets in the git history, the working tree and the container image, including the values of the project's own environment files.",
  semgrep: 'Semgrep: static analysis of the source code and the Dockerfiles with the Semgrep Registry rulesets for their languages.',
  codeql:
    "CodeQL: semantic static analysis of the source code with data-flow tracking (GitHub's security-extended and code-quality queries).",
  sonarqube: 'SonarQube Community Build: static analysis of security, reliability and maintainability, and measures of the code.',
};

const RISK_SCALE: [Severity, string, string][] = [
  ['critical', '9.0 to 10.0', 'Exploitable with little effort, with severe impact: data exposure, remote code execution, a leaked secret.'],
  ['high', '7.0 to 8.9', 'A serious weakness: exploitable, or with a severe impact under some conditions.'],
  ['medium', '4.0 to 6.9', 'A weakness that needs specific conditions or gives limited impact.'],
  ['low', '0.1 to 3.9', 'Hard to exploit, or with minor impact.'],
  ['note', 'none', 'No direct risk: a practice to improve, or a maintenance concern.'],
];

const DISCLAIMER =
  'This report gives the results of automated checks on the repository at the commit stated, on the dates stated. ' +
  'It does not cover changes made since, nor the systems the application runs on. Automated checks find known kinds of ' +
  'weaknesses; the absence of a finding does not prove the absence of a vulnerability. It is a point-in-time view to ' +
  'help prioritise remediation, not a certification of security.';

export interface Assessment {
  title: string;
  blocks: Block[];
}

export function buildAssessment(data: FindingsFile, ctx: AssessmentContext): Assessment {
  const open = data.open.filter(isSecurity);
  const quality = data.quality ?? [];
  const suppressed = (data.suppressed ?? []).filter(isSecurity);
  const fixed = (data.fixed ?? []).filter(isSecurity);
  const ran = data.checks.filter((c) => c.status === 'clean' || c.status === 'findings');
  const issues = issuesOf(open);
  const posture = postureOf(open, data.checks);
  const at = (data.commit ? data.commit.slice(0, 12) : 'an unknown commit') + (data.dirty ? ' with uncommitted changes' : '');
  const where = `${ctx.project} (${data.branch ? `branch ${data.branch}, ` : ''}commit ${at})`;
  const times = data.checks
    .map((c) => c.ranAt)
    .filter((t): t is string => !!t)
    .sort((x, y) => x.localeCompare(y));
  const b: Block[] = [];
  const toc: { n: string; text: string; id: string; level: 2 | 3 }[] = [];
  const section = (n: string, text: string, level: 2 | 3 = 2) => {
    const id = `s-${n.replace(/\.$/, '').replace(/\./g, '-').toLowerCase()}`;
    toc.push({ n, text, id, level });
    b.push({ h: level, text: `${n} ${text}`, id });
  };

  // ---- 1. Introduction
  section('1.', 'Introduction');
  section('1.1', 'Document control', 3);
  b.push({
    table: {
      head: ['Version', 'Date', 'Description', 'Author'],
      rows: [
        ['1.0', dateOf(ctx.generatedAt), `Generated from the results of ${timeOf(data.generatedAt)}, ${where}`, `scanboard ${ctx.version}`],
      ],
    },
  });
  b.push({ p: 'Classification: confidential. It describes security weaknesses: share it only with those who need it.', muted: true });
  const contents = b.length; // the table of contents goes here, once every section is known
  section('1.3', 'Prepared by', 3);
  b.push({
    p: `scanboard ${ctx.version}, an automated tool that runs open-source and free security scanners on the repository and gathers their results. No manual testing was performed.`,
  });
  section('1.4', 'Scope', 3);
  b.push({
    facts: [
      ['Repository', ctx.project],
      ['Branch', data.branch ?? 'unknown'],
      ['Commit', data.commit ? [code(data.commit.slice(0, 12)), data.dirty ? ', with uncommitted changes' : ''] : 'unknown'],
      ['Projects', ctx.projects.length ? ctx.projects.flatMap((p, i) => [i ? ', ' : '', `${p.type} `, code(p.path)]) : 'none detected'],
      ...(ctx.images?.length
        ? ([[ctx.images.length > 1 ? 'Container images' : 'Container image', ctx.images.flatMap((n, i) => [i ? ', ' : '', code(n)])]] as [
            string,
            Inline,
          ][])
        : []),
    ],
  });
  b.push({
    table: {
      head: ['Check', 'Tool', 'What it examined', 'Result'],
      rows: data.checks.map((c) => [
        CHECK_NAMES[c.check].label,
        c.tool ?? '',
        c.target ?? '',
        c.status === 'findings' ? `${plural(c.findings ?? 0, 'finding')}` : STATUS_LABEL[c.status],
      ]),
    },
  });
  section('1.5', 'Limitations', 3);
  b.push({
    ul: [
      ...posture.incomplete.map((c): Inline => [
        { strong: `${CHECK_NAMES[c.check].label}: ${STATUS_LABEL[c.status]}` },
        c.reason ? ` (${c.reason})` : '',
        '. Its kind of weakness is not covered by this report.',
      ]),
      'Automated checks only: no manual penetration testing, no testing of the running application, no review of its design.',
      'Not found by these checks: broken authorization (an endpoint without its permission check, access to another user’s data), tenant isolation, business-logic flaws, authentication design (sessions, password reset, second factor), and the configuration of the systems the application runs on.',
      'Dependency and image checks report published advisories only: a vulnerability not yet published is not reported.',
      `A point-in-time view: the repository at the commit stated${data.dirty ? ', with its uncommitted changes' : ''}, on the dates in the Timeline.`,
    ],
  });
  section('1.6', 'Timeline', 3);
  b.push({
    facts: [
      ['Checks run', times.length ? `${timeOf(times[0])}${times.length > 1 ? ` to ${timeOf(times.at(-1)!)}` : ''}` : 'none'],
      ['Results gathered', timeOf(data.generatedAt)],
      ['Report generated', timeOf(ctx.generatedAt)],
    ],
  });
  section('1.7', 'Disclaimer', 3);
  b.push({ p: DISCLAIMER });

  // ---- 2. Executive summary
  section('2.', 'Executive summary');
  b.push({
    p: `This report presents the results of an automated vulnerability assessment of ${where}: ${plural(ran.length, 'check')} on its source code, dependencies${ctx.images?.length ? (ctx.images.length > 1 ? ', container images' : ', container image') : ''} and git history.`,
  });
  b.push({
    p: [
      { strong: 'Overall risk: ' },
      posture.risk ? risk(posture.risk) : { strong: 'None' },
      '. ',
      !posture.risk
        ? 'The checks found no open security weakness.'
        : posture.exposed
          ? `The most severe open finding in what runs in production is ${RISK_LABEL[posture.risk].toLowerCase()}.`
          : 'Every open finding is in development tooling only (tests, scripts, development dependencies).',
      posture.incomplete.length ? ` ${plural(posture.incomplete.length, 'check')} did not complete: the results are partial.` : '',
    ],
  });
  b.push({
    table: {
      head: SEVERITIES.map((s) => RISK_LABEL[s]),
      rows: [SEVERITIES.map((s) => String(open.filter((f) => f.severity === s).length))],
      numeric: SEVERITIES.map((_, i) => i),
    },
  });
  const rotate = open.filter((f) => f.rotate).length;
  const exploited = open.filter((f) => f.kev).length;
  const fixable = open.filter((f) => f.fixable).length;
  const fresh = open.filter((f) => f.new).length;
  // open or accepted for now, waiting for someone: a key to rotate, a risk to accept, an upgrade to plan
  const waiting = [...open, ...suppressed].filter((f) => f.escalation);
  b.push({
    ul: [
      ...(open.length ? [] : ['No open security findings.']),
      ...(open.length
        ? [
            `${plural(open.length, 'open finding')} in ${plural(issues.length, 'distinct vulnerability', 'distinct vulnerabilities')}: ${posture.exposed} in what runs in production (application code, configuration, production dependencies, the container image, the git history), ${posture.internal} in development tooling only.`,
          ]
        : []),
      ...(exploited
        ? [
            `${plural(exploited, 'finding is', 'findings are')} known to be exploited (listed in CISA’s catalogue of Known Exploited Vulnerabilities): attackers use these weaknesses now, so they come first, whatever their rating.`,
          ]
        : []),
      ...(fixable ? [`${fixable} can be resolved by updating a component, without changing the application’s code.`] : []),
      ...(rotate
        ? [`${plural(rotate, 'secret was', 'secrets were')} exposed: removing them is not enough, their owners must rotate them.`]
        : []),
      `Since the previous scan: ${fresh} new, ${fixed.length} resolved.`,
      ...(waiting.length
        ? [`${plural(waiting.length, 'finding waits', 'findings wait')} for a person’s action or decision (section 3.3).`]
        : []),
      ...(suppressed.length
        ? [`${plural(suppressed.length, 'finding is', 'findings are')} accepted as risks, each with a documented reason (section 3.4).`]
        : []),
    ],
  });
  const top = recommendations(issues);
  if (top.length) {
    b.push({ h: 4, text: 'Key recommendations' });
    b.push({
      ul: top.map(({ issue: x, risk }): Inline => [
        // a rebuild is a note: its rank is that of what it clears, said so
        { strong: `${x.ref} (${risk === x.risk ? RISK_LABEL[risk] : `clears ${RISK_LABEL[risk].toLowerCase()}`})` },
        ` ${x.title.replace(/[\s.:]+$/, '')}. `,
        x.remediation,
      ]),
      ordered: true,
    });
  }

  // ---- 3. Findings
  section('3.', 'Findings');
  section('3.1', 'Summary', 3);
  if (!issues.length) b.push({ p: 'No open security findings.' });
  else
    b.push({
      table: {
        head: ['Ref.', 'Title', 'Risk', 'OWASP Top 10', 'Where', 'Count'],
        rows: issues.map((x) => [
          link(x.ref, `#${x.ref}`),
          [
            x.title,
            x.exploited.length ? [' ', { tag: 'exploited' }] : '',
            x.fresh ? [' ', { tag: 'new' }] : '',
            x.findings.some((f) => f.escalation) ? [' ', { tag: 'escalated' }] : '',
          ],
          risk(x.risk),
          x.category ? x.category.slice(0, 3) : '',
          x.areas.map((a) => AREA_LABEL[a]).join(', '),
          String(x.findings.length),
        ]),
        numeric: [5],
        nowrap: [0],
      },
    });
  section('3.2', 'Details', 3);
  if (!issues.length) b.push({ p: 'None.' });
  for (const x of issues) b.push(...issueBlocks(x));
  section('3.3', 'Waiting for a person', 3);
  b.push({
    p: 'Findings that only a person can resolve, and who: rotating a key, accepting a risk, planning an upgrade. They stay counted above until resolved.',
    muted: true,
  });
  b.push(
    waiting.length
      ? {
          table: {
            head: ['ID', 'Title', 'Risk', 'Action', 'Owner', 'Since'],
            rows: waiting.map((f) => [
              code(f.id),
              f.title,
              risk(f.severity),
              f.escalation!.action,
              f.escalation!.owner ?? '',
              f.escalation!.since,
            ]),
          },
        }
      : { p: 'None.' },
  );
  section('3.4', 'Accepted risks', 3);
  b.push({
    p: 'Findings the project accepted, each with its reason (and an expiry date, when set): they are not counted above.',
    muted: true,
  });
  b.push(
    suppressed.length
      ? {
          table: {
            head: ['ID', 'Title', 'Risk', 'Where', 'Reason', 'Expires'],
            rows: suppressed.map((f) => [
              code(f.id),
              f.title,
              risk(f.severity),
              code(f.location),
              f.suppression.reason,
              f.suppression.expires ?? '',
            ]),
          },
        }
      : { p: 'None.' },
  );
  section('3.5', 'Resolved since the previous scan', 3);
  b.push(
    fixed.length
      ? {
          table: {
            head: ['ID', 'Title', 'Risk', 'Check', 'Last found'],
            rows: fixed.map((f) => [code(f.id), f.title, risk(f.severity), CHECK_NAMES[f.check].label, dateOf(f.since.ranAt)]),
          },
        }
      : { p: 'None.' },
  );

  // ---- 4. Code quality, when it was measured
  const measured = data.checks.find((c) => c.quality?.measures);
  let n = 4;
  if (measured || quality.length) {
    section(`${n}.`, 'Code quality');
    n++;
    b.push({
      p: "The code's maintainability and reliability, and the ratings its analysis gives: not counted in the overall risk above, but weak code is harder to change safely.",
      muted: true,
    });
    if (measured?.quality) {
      b.push({
        table: {
          head: ['Measure', `Value (${CHECK_NAMES[measured.check].label})`],
          rows: measureRows(measured.quality.measures, measured.quality.coverageReports).map((r) => [r.label, r.value]),
        },
      });
      b.push({ p: MEASURES_NOTE, muted: true });
      const rating = measured.quality.measures.ratings?.security;
      if (measured.check === 'sonarqube' && rating) b.push({ p: sonarRatingsNote(rating, open, suppressed), muted: true });
    }
    b.push({
      p: quality.length
        ? `${plural(quality.length, 'open quality finding')}: ${SEVERITIES.map(
            (s) => [s, quality.filter((f) => f.severity === s).length] as const,
          )
            .filter(([, k]) => k)
            .map(([s, k]) => `${k} ${RISK_LABEL[s].toLowerCase()}`)
            .join(', ')}. The project's report.html lists them.`
        : 'No open quality findings.',
    });
  }

  // ---- Licences, when the policy found something
  const licences = data.licences ?? [];
  if (licences.length) {
    section(`${n}.`, 'Licences');
    n++;
    b.push({
      p: 'Production dependencies whose licence the project’s licence policy denies, or whose licence could not be determined: a compliance matter, not a security risk, and not counted above.',
      muted: true,
    });
    b.push({
      table: {
        head: ['Package', 'Version', 'Licence'],
        rows: licences.map((f) => [
          f.package?.name ?? f.location,
          f.package?.version ?? '',
          f.rule === 'licence/denied' ? `${f.title.slice(f.title.indexOf(': ') + 2)}` : 'unknown',
        ]),
      },
    });
  }

  // ---- Appendices
  section('A.', 'Appendix: methodology');
  for (const c of data.checks) {
    b.push({ h: 4, text: CHECK_NAMES[c.check].label });
    b.push({ p: METHOD[c.check] });
    b.push({
      facts: [
        ['Tool', c.tool ?? 'unknown'],
        ['Examined', c.target ?? ''],
        ['Ran', c.ranAt ? timeOf(c.ranAt) : 'never'],
        ['Result', [STATUS_LABEL[c.status], c.reason ? `: ${c.reason}` : '']],
      ],
    });
  }
  section('B.', 'Appendix: risk rating');
  b.push({
    p: "Each finding's risk is the rating its tool gives: the advisory's severity and CVSS base score for a dependency or an image package, the rule's severity for static analysis, critical for a project's own leaked secret. Likelihood and impact are not assessed separately. A vulnerability takes the highest risk of its findings.",
  });
  b.push({
    table: {
      head: ['Risk', 'CVSS 3 score', 'Meaning'],
      rows: RISK_SCALE.map(([s, range, meaning]) => [risk(s), range, meaning]),
    },
  });
  b.push({
    p: 'A rating says what an attack could do, not whether anyone attacks. Two public sources say that for a vulnerability with a CVE, and the findings carry both. CISA’s catalogue of Known Exploited Vulnerabilities (KEV) lists the ones with evidence of exploitation: a finding in it is marked “exploited” and comes first among those of its risk. FIRST’s Exploit Prediction Scoring System (EPSS) gives the probability that a vulnerability is exploited in the next 30 days, and its percentile among all scored vulnerabilities: among findings of the same risk in the same place, the higher comes first. Neither changes a finding’s risk.',
  });
  b.push({
    p: `The overall risk is the highest risk of the open findings in what runs in production: ${EXPOSED.map((a) => AREA_LABEL[a]).join(', ')}. Findings only in development tooling (tests, scripts, development dependencies) make it low at most.`,
  });
  section('C.', 'Appendix: OWASP Top 10:2025');
  b.push({
    p: [
      'Each vulnerability in the category of its weakness (CWE), as ',
      link('the OWASP Top 10:2025', 'https://top10.owasp.org/2025/'),
      ' maps them; a vulnerable or outdated component is A03, whatever its own advisory’s weakness.',
    ],
    muted: true,
  });
  const unmapped = issues.filter((x) => !x.category);
  b.push({
    table: {
      head: ['Category', 'Vulnerabilities', 'Findings', 'Highest risk'],
      rows: [
        ...OWASP_TOP10.map((c) => {
          const these = issues.filter((x) => x.category === c.id);
          return [
            categoryInline(c.id),
            these.length ? these.flatMap((x, i) => [i ? ', ' : '', link(x.ref, `#${x.ref}`)]) : '',
            String(these.reduce((k, x) => k + x.findings.length, 0)),
            these.length ? risk(these[0].risk) : '',
          ];
        }),
        ...(unmapped.length
          ? [
              [
                'Not mapped (no CWE, or none in the list)',
                unmapped.flatMap((x, i) => [i ? ', ' : '', link(x.ref, `#${x.ref}`)]),
                String(unmapped.reduce((k, x) => k + x.findings.length, 0)),
                risk(unmapped[0].risk),
              ] as Inline[],
            ]
          : []),
      ],
      numeric: [2],
    },
  });
  section('D.', 'Appendix: files');
  b.push({
    p: [
      'Alongside this report, ',
      code(`${ctx.outDir}/assessment.cdx.json`),
      ': the vulnerable components of section 3 (dependencies, image packages, end-of-life packages) and their vulnerabilities, with what was done about each, as a CycloneDX 1.6 vulnerability disclosure report (VDR), for supply-chain and dependency-tracking tools.',
    ],
  });
  b.push({
    p: 'The results this report was generated from, in the repository (they are not shared with it):',
    muted: true,
  });
  b.push({
    ul: [
      [code(`${ctx.outDir}/findings.json`), ': every finding, for scripts'],
      [code(`${ctx.outDir}/findings.sarif`), ': the same in SARIF 2.1.0, for code-scanning tools'],
      [code(`${ctx.outDir}/report.html`), ' and ', code(`${ctx.outDir}/report.md`), ': the working report, for developers'],
      ...data.checks
        .filter((c) => c.report)
        .map((c): Inline => [code(c.report!), `: the tool's own report (${CHECK_NAMES[c.check].label})`]),
    ],
  });

  // the table of contents, after document control
  b.splice(
    contents,
    0,
    { h: 3, text: '1.2 Contents', id: 's-1-2' },
    {
      ul: toc.map((t): Inline => link(`${t.level === 3 ? ' ' : ''}${t.n} ${t.text}`, `#${t.id}`)),
    },
  );
  return { title: `Vulnerability assessment: ${ctx.project}`, blocks: [...cover(ctx, where), ...b] };
}

/** SonarQube's security rating (MQR mode): the letter its worst open security issue gives; A when there is none. */
const SONAR_SECURITY_RATING: Record<Severity, string> = { critical: 'E', high: 'D', medium: 'C', low: 'B', note: 'A' };

const worstOf = (list: Entry[]) => SEVERITIES.find((s) => list.some((f) => f.severity === s));

/**
 * Why SonarQube's ratings may disagree with the overall risk, and, when the findings accepted in scanboard.json are
 * what gives the security rating (SonarQube still counts them: it doesn't read scanboard.json), how many.
 */
export function sonarRatingsNote(rating: string, open: Entry[], suppressed: Entry[]): string {
  const note =
    "The ratings are SonarQube's, from its own analysis of the code: they don't weigh dependencies, images or secrets, nor the findings accepted in scanboard.json, so they can differ from the overall risk (section 2): the highest risk of every check's open findings in what runs in production.";
  const accepted = suppressed.filter((f) => f.check === 'sonarqube');
  const top = worstOf(accepted);
  if (!top || SONAR_SECURITY_RATING[top] !== rating) return note;
  const openTop = worstOf(open.filter((f) => f.check === 'sonarqube'));
  if (openTop && SEVERITIES.indexOf(openTop) <= SEVERITIES.indexOf(top)) return note; // the open ones give it as well
  const n = accepted.filter((f) => f.severity === top).length;
  return `${note} Here the security rating ${rating} comes from ${plural(n, 'finding')} of ${top} security impact accepted in scanboard.json, which SonarQube still counts as open.`;
}

function cover(ctx: AssessmentContext, where: string): Block[] {
  return [
    { h: 1, text: 'Vulnerability Assessment Report', id: 'cover' },
    {
      facts: [
        ['Subject', where],
        ['Date', dateOf(ctx.generatedAt)],
        ['Prepared with', `scanboard ${ctx.version}`],
        ['Classification', 'Confidential'],
      ],
    },
    { pageBreak: true },
  ];
}

function issueBlocks(x: Issue): Block[] {
  const first = x.findings[0];
  const pkg = first.package;
  const facts: [string, Inline][] = [
    ['Risk', [risk(x.risk), x.score !== undefined ? ` (CVSS ${x.score.toFixed(1)})` : '']],
    ...(x.exploited.length || x.epss
      ? ([
          [
            'Exploitation',
            [
              x.exploited.length
                ? [
                    { strong: 'Known to be exploited' },
                    `: ${x.exploited.map((f) => kevText(f.kev!).replace(/^known to be exploited: /, '')).join('; ')}.`,
                    x.epss ? ' ' : '',
                  ]
                : '',
              x.epss ? `${epssText(x.epss)}: the probability of an exploit in the next 30 days.` : '',
            ],
          ],
        ] as [string, Inline][])
      : []),
    ['OWASP Top 10', categoryInline(x.category)],
    ...(x.cwe.length ? ([['Weakness', cweLinks(x.cwe)]] as [string, Inline][]) : []),
    ['Found by', [CHECK_NAMES[x.check].label, x.rule ? [', rule ', x.url ? link(code(x.rule), webUrl(x.url)) : code(x.rule)] : '']],
    [
      'Where',
      x.kind === 'component'
        ? [code(`${pkg!.name}@${pkg!.version}`), ` (${pkg!.ecosystem}), ${x.areas.map((a) => AREA_LABEL[a]).join(', ')}`]
        : `${plural(x.findings.length, 'place')} in ${plural(x.files, 'file')}: ${x.areas.map((a) => AREA_LABEL[a]).join(', ')}`,
    ],
  ];
  const blocks: Block[] = [{ h: 4, text: `${x.ref} ${x.title}`, id: x.ref }, { facts }];
  // a secret's details are its fingerprint, already in the table's ID: the title says what it is
  const description = (x.kind === 'component' && x.findings.length > 1) || x.check === 'secrets' ? undefined : first.details;
  if (description) blocks.push({ p: [{ strong: 'Description. ' }, description] });
  blocks.push({ p: [{ strong: 'Remediation. ' }, x.remediation] });
  blocks.push(
    x.kind === 'component'
      ? {
          table: {
            head: ['Advisory', 'Title', 'Risk', 'Fixed in', 'ID'],
            rows: x.findings.map((f) => [
              f.url ? link(f.rule, webUrl(f.url)) : f.rule,
              [
                f.title,
                f.kev ? [' ', { tag: 'exploited' }] : '',
                f.new ? [' ', { tag: 'new' }] : '',
                f.escalation ? [' ', { tag: 'escalated' }] : '',
              ],
              risk(f.severity),
              f.package?.fixedIn ?? 'no fix yet',
              code(f.id),
            ]),
          },
        }
      : {
          table: {
            head: ['Location', 'Risk', 'ID'],
            rows: x.findings.map((f) => [
              [
                code(f.location),
                f.new ? [' ', { tag: 'new' }] : '',
                f.rotate ? [' ', { tag: 'rotate' }] : '',
                f.escalation ? [' ', { tag: 'escalated' }] : '',
              ],
              risk(f.severity),
              code(f.id),
            ]),
          },
        },
  );
  return blocks;
}

// ---------- HTML

const inlineHtml = (x: Inline): Raw => {
  if (typeof x === 'string') return html`${x}`;
  if (Array.isArray(x)) return html`${x.map(inlineHtml)}`;
  if ('code' in x) return html`<code>${x.code}</code>`;
  if ('strong' in x) return html`<strong>${inlineHtml(x.strong)}</strong>`;
  if ('risk' in x) return html`<span class="risk risk-${x.risk}">${RISK_LABEL[x.risk]}</span>`;
  if ('tag' in x) return html`<span class="tag tag-${x.tag}">${x.tag}</span>`;
  const href = x.href?.startsWith('#') ? x.href : webUrl(x.href);
  return href ? html`<a href="${href}">${inlineHtml(x.link)}</a>` : inlineHtml(x.link);
};

const blockHtml = (b: Block): Raw => {
  if ('h' in b) {
    const id = b.id ? html` id="${b.id}"` : '';
    if (b.h === 1) return html`<h1${id}>${b.text}</h1>`;
    return b.h === 2 ? html`<h2${id}>${b.text}</h2>` : b.h === 3 ? html`<h3${id}>${b.text}</h3>` : html`<h4${id}>${b.text}</h4>`;
  }
  if ('p' in b) return html`<p${b.muted ? html` class="muted"` : ''}>${inlineHtml(b.p)}</p>`;
  if ('ul' in b) {
    const items = b.ul.map((i) => html`<li>${inlineHtml(i)}</li>`);
    return b.ordered
      ? html`<ol>
          ${items}
        </ol>`
      : html`<ul>
          ${items}
        </ul>`;
  }
  if ('facts' in b)
    return html`<dl class="facts">
      ${b.facts.map(
        ([k, v]) =>
          html`<dt>${k}</dt>
            <dd>${inlineHtml(v)}</dd>`,
      )}
    </dl>`;
  if ('pageBreak' in b) return html`<div class="page-break"></div>`;
  const num = new Set(b.table.numeric ?? []);
  const nowrap = new Set(b.table.nowrap ?? []);
  const cell = (i: number) => {
    const names = [num.has(i) ? 'num' : '', nowrap.has(i) ? 'nowrap' : ''].filter(Boolean).join(' ');
    return names ? html` class="${names}"` : '';
  };
  return html`<table>
    <thead>
      <tr>
        ${b.table.head.map((h, i) => html`<th scope="col" ${cell(i)}>${h}</th>`)}
      </tr>
    </thead>
    <tbody>
      ${b.table.rows.map(
        (r) =>
          html`<tr>
            ${r.map((c, i) => html`<td${cell(i)}>${inlineHtml(c)}</td>`)}
          </tr>`,
      )}
    </tbody>
  </table>`;
};

const STYLE = `
:root { color-scheme: light; --text: #16161a; --muted: #5a5a64; --border: #d4d4dc; --head: #f3f4f7; --accent: #1f4fc0;
  --critical: #b3261e; --high: #b04f00; --medium: #7d5c00; --low: #1f5fbf; --note: #55555e;
  --critical-bg: #fde8e8; --high-bg: #fdeedd; --medium-bg: #fbf3d5; --low-bg: #e4eefc; --note-bg: #ececef; }
* { box-sizing: border-box; }
body { margin: 0; background: #e9e9ee; color: var(--text); font: 10.5pt/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 210mm; margin: 24px auto; padding: 18mm 16mm; background: #fff; box-shadow: 0 1px 8px rgba(0,0,0,.12); }
h2 { font-size: 16pt; margin: 28px 0 10px; padding-bottom: 4px; border-bottom: 2px solid var(--text); break-after: avoid; }
h3 { font-size: 12.5pt; margin: 20px 0 8px; break-after: avoid; }
h4 { font-size: 11pt; margin: 18px 0 6px; break-after: avoid; }
h1 { font-size: 26pt; margin: 0 0 10mm; line-height: 1.2; }
.brand { display: flex; align-items: center; gap: 8px; margin: 0 0 14mm; font-size: 12pt; font-weight: 600; letter-spacing: 0.01em; }
.brand img { display: block; }
p { margin: 6px 0 10px; }
.muted { color: var(--muted); font-size: 9.5pt; }
a { color: var(--accent); text-decoration: none; }
code { font: 0.88em/1.4 ui-monospace, "Cascadia Code", Consolas, monospace; overflow-wrap: anywhere; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 9pt; }
th, td { text-align: left; vertical-align: top; padding: 4px 6px; border: 1px solid var(--border); overflow-wrap: anywhere; }
th { background: var(--head); font-weight: 600; }
th, td.nowrap { white-space: nowrap; overflow-wrap: normal; }
.num { text-align: right; }
tr { break-inside: avoid; }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: 2px 14px; margin: 6px 0 10px; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.risk { display: inline-block; padding: 0 6px; border-radius: 3px; font-weight: 600; font-size: 0.9em; white-space: nowrap; }
.risk-critical { color: var(--critical); background: var(--critical-bg); }
.risk-high { color: var(--high); background: var(--high-bg); }
.risk-medium { color: var(--medium); background: var(--medium-bg); }
.risk-low { color: var(--low); background: var(--low-bg); }
.risk-note { color: var(--note); background: var(--note-bg); }
.tag { font-size: 0.75em; font-weight: 600; text-transform: uppercase; padding: 0 4px; border: 1px solid currentColor; border-radius: 3px; color: var(--accent); }
.tag-rotate, .tag-exploited { color: var(--critical); }
ul, ol { margin: 6px 0 10px; padding-left: 22px; }
li { margin: 2px 0; }
.page-break { break-after: page; }
@page { size: A4; margin: 16mm 14mm; }
@media print {
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { background: #fff; }
  main { margin: 0; padding: 0; max-width: none; box-shadow: none; }
}
`;

export function renderAssessmentHtml(a: Assessment): string {
  const sha = `'sha256-${createHash('sha256').update(STYLE).digest('base64')}'`;
  const csp = `default-src 'none'; style-src ${sha}; img-src data:; base-uri 'none'; form-action 'none'`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${esc(csp)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(a.title)}</title>
<link rel="icon" type="image/svg+xml" href="${ICON_DATA_URL}">
<style>${STYLE}</style>
</head>
<body>
<main>
${BRAND_HTML}
${a.blocks.map((b) => blockHtml(b).s).join('\n')}
</main>
</body>
</html>
`;
}

// ---------- Markdown

/**
 * A code span shows its backslashes as written: outside a table, `\|` would show the backslash. In a table cell, GFM
 * (GitHub, VS Code) takes away only the backslash before a pipe, so a pipe gets one and a backslash none: `a\\|b`
 * there shows a\|b, and escaping the backslash too would show it twice.
 */
const codeMd = (code: string, cell: boolean) => {
  const text = code.replace(/`/g, "'");
  return `\`${cell ? text.replace(/\|/g, '\\|') : text}\``;
};

/** `cell`: inside a table, where a pipe ends the cell. */
const inlineMd = (x: Inline, cell = false): string => {
  if (typeof x === 'string') return mdEscape(x);
  if (Array.isArray(x)) return x.map((y) => inlineMd(y, cell)).join('');
  if ('code' in x) return codeMd(x.code, cell);
  if ('strong' in x) {
    // "**Description. **" isn't bold in Markdown: the space goes after the closing stars
    const inner = inlineMd(x.strong, cell);
    const text = inner.trimEnd();
    return `**${text}**${inner.slice(text.length)}`;
  }
  if ('risk' in x) return `**${RISK_LABEL[x.risk]}**`;
  if ('tag' in x) return `_${x.tag}_`;
  const href = x.href?.startsWith('#') ? `#${x.href.slice(1).toLowerCase()}` : webUrl(x.href);
  return href ? `[${inlineMd(x.link, cell)}](${href})` : inlineMd(x.link, cell);
};

const blockMd = (b: Block): string => {
  if ('h' in b) return `${b.id ? `<a id="${b.id.toLowerCase()}"></a>\n\n` : ''}${'#'.repeat(b.h)} ${mdEscape(b.text)}`;
  if ('p' in b) return b.muted ? `_${inlineMd(b.p)}_` : inlineMd(b.p);
  if ('ul' in b) return b.ul.map((i, k) => `${b.ordered ? `${k + 1}.` : '-'} ${inlineMd(i).replace(/^ /, '  ')}`).join('\n');
  if ('facts' in b) return b.facts.map(([k, v]) => `- **${mdEscape(k)}:** ${inlineMd(v)}`).join('\n');
  if ('pageBreak' in b) return '---';
  const num = new Set(b.table.numeric ?? []);
  return [
    `| ${b.table.head.map(mdEscape).join(' | ')} |`,
    `| ${b.table.head.map((_, i) => (num.has(i) ? '---:' : '---')).join(' | ')} |`,
    ...b.table.rows.map((r) => `| ${r.map((c) => inlineMd(c, true)).join(' | ')} |`),
  ].join('\n');
};

export function renderAssessmentMarkdown(a: Assessment): string {
  return `${a.blocks.map(blockMd).join('\n\n')}\n`;
}
