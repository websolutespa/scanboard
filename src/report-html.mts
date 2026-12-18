/**
 * The HTML report (<dataDir>/security/report.html): the same checks, findings and suppressions as report.md, in one
 * self-contained page to read in a browser, with filters (severity, check, area, text), the details of each finding
 * folded under it, links that open the file at the line in VS Code, and a button that copies a suppression entry.
 * Each check's row has a button that copies the command to re-run that check alone (with the latest scanboard).
 * Findings new since their check's previous run are marked (and can be filtered); what it fixed is listed. Code quality
 * (QUALITY_CHECKS) has a section of its own after the security findings: the measures, then its findings, filtered the
 * same way; the severity tiles count security findings only.
 * While a check runs, the page reloads itself every few seconds, keeping the filters and the open findings.
 *
 * Every value comes from the scanners (rule texts, advisories, file paths), so none of it is trusted: the page is built
 * with `html`, which escapes every interpolated value, links are only http(s), vscode://file or relative, and a
 * Content-Security-Policy allows nothing but this page's own style and script (by hash): no network, no other script.
 *
 * Kept free of side effects so it can be tested (test/report-html.test.ts).
 */
import { createHash } from 'node:crypto';
import { epssText, kevText } from './exploit.mjs';
import { ICON_DATA_URL } from './icon.mjs';
import {
  changesLine,
  CHECK_NAMES,
  CHECKS,
  fixedSince,
  fmtMs,
  isQuality,
  isQualityCheck,
  KEV_NOTE,
  MEASURES_NOTE,
  measureRows,
  newIds,
  QUALITY_NOTE,
  LICENCES_NOTE,
  isLicence,
  SEVERITIES,
  sides,
  type CheckResult,
  type Escalation,
  escalationText,
  type ReportContext,
  type SecurityFinding,
  type Side,
  type Suppression,
  type SuppressionCheck,
} from './findings.mjs';
import type { SonarFileMeasure } from './sonarqube-server.mjs';
import { trimEnd } from './text.mjs';

export interface HtmlReportContext extends ReportContext {
  /** the repository root, absolute: file links open in VS Code at vscode://file/<root>/<file>:<line> */
  root: string;
  /** the findings waiting for a person ("escalations"), by ID: set by renderHtmlReport */
  escalated?: Map<string, Escalation>;
}

// ---------- escaping: a value goes into the page only through `html`

export class Raw {
  constructor(readonly s: string) {}
}
export type Part = string | number | boolean | undefined | null | Raw | Part[];

export const esc = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

const part = (v: Part): string =>
  v instanceof Raw ? v.s : Array.isArray(v) ? v.map(part).join('') : v === undefined || v === null || v === false ? '' : esc(String(v));

/** A template whose every `${value}` is escaped, unless it is itself the result of `html`. */
export function html(strings: TemplateStringsArray, ...values: Part[]): Raw {
  let out = strings[0];
  values.forEach((v, i) => (out += part(v) + strings[i + 1]));
  return new Raw(out);
}

/** Only web links: an advisory URL with any other scheme (javascript:, data:, file:) is shown as text. */
export const webUrl = (u: string | undefined) => (u && /^https?:\/\//i.test(u) ? u : undefined);

const encodePath = (p: string) => encodeURI(p).replace(/#/g, '%23').replace(/\?/g, '%3F');

/** vscode://file/C:/repo/src/a.ts:12 (Windows) or vscode://file/home/me/repo/src/a.ts:12 */
export function editorHref(root: string, file: string, line?: number): string {
  const abs = `${trimEnd(root.replace(/\\/g, '/'), '/')}/${file.replace(/\\/g, '/').replace(/^\/+/, '')}`;
  return `vscode://file/${encodePath(abs.replace(/^\/+/, ''))}${line ? `:${line}` : ''}`;
}

// ---------- the page

const SEVERITY_LABEL: Record<(typeof SEVERITIES)[number], string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  note: 'Note',
};

const date = (t: number) => new Date(t).toLocaleString('en-GB');
const time = (t: number) => new Date(t).toLocaleTimeString('en-GB', { hour12: false });

function where(f: SecurityFinding, ctx: HtmlReportContext): Raw {
  if (!f.file) return html`<code>${f.location}</code>`;
  return html`<a href="${editorHref(ctx.root, f.file, f.line)}" title="Open in VS Code"><code>${f.location}</code></a>`;
}

function checkResult(r: CheckResult | undefined, open: number): Raw {
  if (!r) return html`<span class="muted">not run yet</span>`;
  if (r.status === 'skipped') return html`<span class="status skipped">skipped</span> <span class="muted">${r.reason}</span>`;
  if (r.status === 'error') return html`<span class="status error">failed</span> <span class="muted">${r.reason}</span>`;
  // a partial result: what couldn't be checked (one project of several)
  const partial = r.reason ? html`<div class="partial">${r.reason}</div>` : '';
  const changes = r.changes ? html`<div class="changes">${changesLine(r.changes)}</div>` : '';
  if (!r.findings.length) return html`<span class="status clean">clean</span>${changes}${partial}`;
  const suppressed = r.findings.length - open;
  return html`<span class="status findings">${open} open</span
    >${suppressed > 0 ? html` <span class="muted">(${suppressed} suppressed)</span>` : ''}${changes}${partial}`;
}

/** The command a check's row copies, to re-run it alone: always the latest scanboard, whatever ran this report. */
export const RERUN_COMMAND = 'npx -y @websolutespa/scanboard@latest';

function checksTable(results: Partial<Record<(typeof CHECKS)[number], CheckResult>>, s: SuppressionCheck, ctx: HtmlReportContext): Raw {
  const rows = (ctx.checks ?? CHECKS).map((c) => {
    const r = results[c];
    const open = s.open.filter((f) => f.check === c).length;
    const stale = !!(r?.commit && ctx.commit && (r.commit !== ctx.commit || r.dirty !== ctx.dirty));
    const since = ctx.running?.[c];
    return html`<tr>
      <th scope="row">${CHECK_NAMES[c].label}</th>
      <td>${r ? r.target : html`<span class="muted">—</span>`}</td>
      <td>${checkResult(r, open)}</td>
      <td>
        ${r ? date(r.ranAt) : html`<span class="muted">—</span>`}${
          since !== undefined
            ? html`<div class="running">running since ${time(since)}</div>`
            : html`<div>
                <button
                  type="button"
                  class="rerun"
                  data-copy="${RERUN_COMMAND} ${c}"
                  title="Paste it in a terminal in the repository, then reload this page: it follows the run"
                >
                  Copy re-run command
                </button>
              </div>`
        }
      </td>
      <td>
        ${r?.commit ? html`<code>${r.commit}${r.dirty ? '+' : ''}</code>${stale ? html` <span class="stale" title="Ran on another state of the code than the current one: re-run it before relying on it">stale</span>` : ''}` : html`<span class="muted">—</span>`}
      </td>
      <td>${r ? fmtMs(r.ms) : html`<span class="muted">—</span>`}</td>
      <td>
        ${r?.report ? html`<a href="${encodePath(`${ctx.rootFromReport}/${r.report}`)}">${r.report.split('/').pop()}</a>` : html`<span class="muted">—</span>`}
      </td>
    </tr>`;
  });
  return html`<div class="table-wrap">
    <table class="checks">
      <thead>
        <tr>
          <th scope="col">Check</th>
          <th scope="col">Scanned</th>
          <th scope="col">Result</th>
          <th scope="col">Ran</th>
          <th scope="col">Commit</th>
          <th scope="col">Time</th>
          <th scope="col">Tool report</th>
        </tr>
      </thead>
      <tbody>
        ${rows}
      </tbody>
    </table>
  </div>`;
}

/**
 * A finding's card. In a rule's group whose title it shares (`groupTitle`), it's marked `as-group`: the printed page
 * doesn't repeat that title on each of the group's findings.
 */
function finding(f: SecurityFinding, ctx: HtmlReportContext, isNew: boolean, suppression?: Suppression, groupTitle?: string): Raw {
  const status = suppression ? 'suppressed' : 'open';
  const pkg = f.package;
  const escalation = ctx.escalated?.get(f.id);
  return html`<details
    class="finding${f.title === groupTitle ? ' as-group' : ''}"
    id="${f.id}"
    data-status="${status}"
    data-severity="${f.severity}"
    data-check="${f.check}"
    data-area="${f.area}"
    data-new="${isNew ? 'new' : 'seen'}"
    data-exploited="${f.kev ? 'kev' : 'no'}"
  >
    <summary>
      <span class="sev sev-${f.severity}">${SEVERITY_LABEL[f.severity]}${f.score !== undefined ? ` ${f.score.toFixed(1)}` : ''}</span>
      <span class="title"
        >${f.title}${isNew ? html` <span class="new" title="New since its check's previous run">new</span>` : ''}${f.kev ? html` <span class="exploited" title="In CISA's catalogue of Known Exploited Vulnerabilities">exploited</span>` : ''}${f.rotate ? html` <span class="rotate">rotate</span>` : ''}${escalation ? html` <span class="escalated" title="Waiting for a person: see Escalated">escalated</span>` : ''}</span
      >
      <span class="meta"><code>${f.id}</code> · ${CHECK_NAMES[f.check].label} · ${f.area} · <span class="loc">${f.location}</span></span>
    </summary>
    <div class="body">
      <dl>
        <dt>Rule</dt>
        <dd><code>${f.rule}</code></dd>
        <dt>Where</dt>
        <dd>${where(f, ctx)}</dd>
        ${
          pkg
            ? html`<dt>Package</dt>
                <dd>
                  ${pkg.ecosystem}
                  <code>${pkg.name}@${pkg.version}</code
                  >${f.licence ? '' : pkg.fixedIn ? html`, fixed in <code>${pkg.fixedIn}</code>` : ', no fix yet'}${pkg.via?.length ? html`<div class="muted">via ${pkg.via.join(' › ')}</div>` : ''}
                </dd>`
            : ''
        }
        ${
          f.kev || f.epss
            ? html`<dt>Exploitation</dt>
                <dd>
                  ${f.kev ? html`<strong>${kevText(f.kev)}</strong>` : ''}${f.kev && f.epss ? ' · ' : ''}${f.epss ? html`${epssText(f.epss)}<span class="muted">: the probability of an exploit in the next 30 days</span>` : ''}
                </dd>`
            : ''
        }
        ${
          escalation
            ? html`<dt>Escalated</dt>
                <dd>${escalationText(escalation).replace(/^escalated /, '')}</dd>`
            : ''
        }
        ${
          f.details
            ? html`<dt>Details</dt>
                <dd class="pre">${f.details}</dd>`
            : ''
        }
        <dt>Fix</dt>
        <dd>${f.fix}</dd>
        ${
          f.rotate
            ? html`<dt>Rotate</dt>
                <dd>The key's owner must revoke and replace it: deleting the copy doesn't undo the exposure. It can't be suppressed.</dd>`
            : ''
        }
        ${
          webUrl(f.url)
            ? html`<dt>More</dt>
                <dd><a href="${webUrl(f.url)}" rel="noreferrer noopener" target="_blank">${f.url}</a></dd>`
            : f.url
              ? html`<dt>More</dt>
                  <dd><code>${f.url}</code></dd>`
              : ''
        }
        ${
          suppression
            ? html`<dt>Suppressed</dt>
                <dd>
                  ${suppression.reason}${suppression.expires ? html` <span class="muted">(until ${suppression.expires})</span>` : ''}
                </dd>`
            : ''
        }
      </dl>
      <div class="actions">
        <button type="button" data-copy="${f.id}">Copy ID</button>
        ${!suppression && !f.rotate ? html`<button type="button" data-suppress="${f.id}" title='An entry for "suppressions" in scanboard.json: write the reason before saving'>Copy suppression entry</button>` : ''}
      </div>
    </div>
  </details>`;
}

/**
 * Findings in groups of one check's rule, in the order of their most urgent finding (the list is sorted by priority):
 * a rule that matched many places is one entry, the places inside it. A finding alone with its rule is a group of one.
 */
export function byRule<T>(list: T[], of: (x: T) => SecurityFinding): T[][] {
  const groups = new Map<string, T[]>();
  for (const x of list) {
    const k = `${of(x).check}\0${of(x).rule}`;
    const g = groups.get(k);
    if (g) g.push(x);
    else groups.set(k, [x]);
  }
  return [...groups.values()];
}

/** "9 findings in 7 files": how many, and where (files or packages, when they all have one). */
function groupCount(fs: SecurityFinding[]): string {
  let unit: 'file' | 'package' | undefined;
  if (fs.every((f) => f.file)) unit = 'file';
  else if (fs.every((f) => f.package)) unit = 'package';
  const places = unit && new Set(fs.map((f) => (unit === 'file' ? f.file : f.package?.name))).size;
  return `${fs.length} findings${places ? ` in ${places} ${unit}${places === 1 ? '' : 's'}` : ''}`;
}

interface Card {
  f: SecurityFinding;
  /** its card, in a group of that title or alone */
  card: (groupTitle?: string) => Raw;
}

/**
 * A rule's findings, two or more, under one heading: the highest severity (the first's), the rule, how many and where;
 * their cards inside, as anywhere else. With the board's "Group by rule" off, the script shows them as a flat list.
 */
function ruleGroup(cards: Card[], status: 'open' | 'suppressed', fresh: Set<string>): Raw {
  const fs = cards.map((c) => c.f);
  const first = fs[0];
  const news = fs.filter((f) => fresh.has(f.id)).length;
  const suppressible = fs.filter((f) => !f.rotate);
  // entries to paste into "suppressions", each reason empty on purpose (as a single finding's)
  const entries = suppressible.map((f) => JSON.stringify({ id: f.id, reason: '' }, null, 2)).join(',\n');
  return html`<details class="group" data-status="${status}" data-key="${status}:${first.check}:${first.rule}">
    <summary>
      <span class="sev sev-${first.severity}">${SEVERITY_LABEL[first.severity]}</span>
      <span class="title"
        >${first.title}
        <span class="times">×${fs.length}</span
        >${news ? html` <span class="new" title="New since their check's previous run">${news} new</span>` : ''}${fs.some((f) => f.kev) ? html` <span class="exploited" title="In CISA's catalogue of Known Exploited Vulnerabilities">exploited</span>` : ''}${fs.some((f) => f.rotate) ? html` <span class="rotate">rotate</span>` : ''}</span
      >
      <span class="meta">${CHECK_NAMES[first.check].label} · <code>${first.rule}</code> · ${groupCount(fs)}</span>
    </summary>
    <div class="members">
      <div class="actions group-actions">
        <button type="button" data-copy="${fs.map((f) => f.id).join('\n')}">Copy the ${fs.length} IDs</button>
        ${status === 'open' && suppressible.length ? html`<button type="button" data-copy="${entries}" title='Entries for "suppressions" in scanboard.json: write each reason before saving'>Copy ${suppressible.length} suppression entries</button>` : ''}
      </div>
      ${cards.map((c) => c.card(first.title))}
    </div>
  </details>`;
}

/** A list's cards, the findings of a rule with several as one ruleGroup. */
function grouped(cards: Card[], status: 'open' | 'suppressed', fresh: Set<string>): Raw[] {
  return byRule(cards, (c) => c.f).map((g) => (g.length > 1 ? ruleGroup(g, status, fresh) : g[0].card()));
}

function chips(name: string, label: string, values: { value: string; text: string }[]): Raw {
  return html`<div class="chips" role="group" aria-label="${label}" data-filter="${name}">
    <span class="chips-label">${label}</span>
    ${values.map((v) => html`<button type="button" class="chip${name === 'severity' ? ` sev-${v.value}` : ''}" data-value="${v.value}" aria-pressed="true">${v.text} <span class="count"></span></button>`)}
  </div>`;
}

/**
 * A list of findings with its own tabs (open, suppressed), text filter and chips: one for security, one for quality.
 * The script finds each by its `board` class, and keeps its filters in the URL under its name (security's unprefixed).
 */
function board(
  name: 'security' | 'quality' | 'licences',
  side: Side,
  results: Partial<Record<(typeof CHECKS)[number], CheckResult>>,
  ctx: HtmlReportContext,
): Raw {
  const all = [...side.open, ...side.suppressed.map((x) => x.finding)];
  if (!all.length) return html`<p class="muted">None.</p>`;
  const fresh = newIds(results);
  const checksPresent = CHECKS.filter((c) => all.some((f) => f.check === c));
  const areasPresent = [...new Set(all.map((f) => f.area))];
  // the "since the previous run" filter, once a check of this side has something to compare with
  const compared = Object.values(results).some(
    (r) =>
      r.changes &&
      (name === 'security' ||
        (name === 'quality' && (r.findings.some(isQuality) || isQualityCheck(r.check))) ||
        (name === 'licences' && r.findings.some(isLicence))),
  );
  const open = grouped(
    side.open.map((f) => ({ f, card: (title?: string) => finding(f, ctx, fresh.has(f.id), undefined, title) })),
    'open',
    fresh,
  );
  const suppressed = grouped(
    side.suppressed.map((x) => ({
      f: x.finding,
      card: (title?: string) => finding(x.finding, ctx, fresh.has(x.finding.id), x.suppression, title),
    })),
    'suppressed',
    fresh,
  );
  // the toggle only where it changes something
  const hasGroups = [side.open, side.suppressed.map((x) => x.finding)].some((l) => byRule(l, (f) => f).some((g) => g.length > 1));
  return html`<div class="board grouped" data-board="${name}">
    <div class="tabs" role="tablist">
      <button type="button" role="tab" data-tab="open" aria-selected="true">Open <span class="count">${side.open.length}</span></button>
      <button type="button" role="tab" data-tab="suppressed" aria-selected="false">
        Suppressed <span class="count">${side.suppressed.length}</span>
      </button>
    </div>
    <div class="filters">
      <input type="search" class="q" placeholder="Filter by ID, title, rule, location…" aria-label="Filter ${name} findings" />
      ${chips(
        'severity',
        'Severity',
        SEVERITIES.map((v) => ({ value: v, text: SEVERITY_LABEL[v] })),
      )}
      ${chips(
        'check',
        'Check',
        checksPresent.map((v) => ({ value: v, text: CHECK_NAMES[v].label })),
      )}
      ${chips(
        'area',
        'Area',
        areasPresent.map((v) => ({ value: v, text: v })),
      )}
      ${
        compared
          ? chips('new', 'Previous run', [
              { value: 'new', text: 'New' },
              { value: 'seen', text: 'Seen before' },
            ])
          : ''
      }
      ${
        all.some((f) => f.kev)
          ? chips('exploited', 'Exploitation', [
              { value: 'kev', text: 'Known exploited' },
              { value: 'no', text: 'Not known' },
            ])
          : ''
      }
      <div class="toolbar">
        <span class="shown muted" aria-live="polite"></span>${
          hasGroups
            ? html`<label class="grouping" title="A rule's findings under one heading"
                ><input type="checkbox" role="switch" checked /> Group by rule</label
              >`
            : ''
        }<button type="button" class="expand">Expand all</button><button type="button" class="collapse">Collapse all</button>
      </div>
    </div>
    <div class="list">${open}${suppressed}</div>
    <p class="empty muted" hidden>No finding matches the filters.</p>
  </div>`;
}

function filesTable(column: string, list: SonarFileMeasure[], ctx: HtmlReportContext): Raw {
  return html`<div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th scope="col">File</th>
          <th scope="col" class="num">${column}</th>
        </tr>
      </thead>
      <tbody>
        ${list.map(
          (x) =>
            html`<tr>
              <td>
                <a href="${editorHref(ctx.root, x.file)}" title="Open in VS Code"><code>${x.file}</code></a>
              </td>
              <td class="num">${x.value.toLocaleString('en-GB')}</td>
            </tr>`,
        )}
      </tbody>
    </table>
  </div>`;
}

/** The measures of each quality check that has them, then the quality board; nothing until a quality check has run. */
function qualitySection(results: Partial<Record<(typeof CHECKS)[number], CheckResult>>, side: Side, ctx: HtmlReportContext): Raw | '' {
  const measured = (ctx.checks ?? CHECKS).filter((c) => isQualityCheck(c) && results[c]?.quality);
  if (!measured.length && !side.open.length && !side.suppressed.length) return '';
  return html`<section>
    <h2>Code quality</h2>
    <p class="muted">${QUALITY_NOTE}</p>
    ${measured.map((c) => {
      const q = results[c]!.quality!;
      return html`<h3>Measures <span class="muted">${CHECK_NAMES[c].label}</span></h3>
        <div class="table-wrap">
          <table class="measures">
            <tbody>
              ${measureRows(q.measures, q.coverageReports).map(
                (r) =>
                  html`<tr>
                    <th scope="row">${r.label}</th>
                    <td>${r.rating ? html`<span class="rating rating-${r.rating}">${r.value}</span>` : r.value}</td>
                  </tr>`,
              )}
            </tbody>
          </table>
        </div>
        <p class="muted note">${MEASURES_NOTE}</p>
        ${
          q.mostComplex.length || q.mostDuplicated.length
            ? html`<div class="files">
                ${
                  q.mostComplex.length
                    ? html`<div>
                        <h4>Most complex files</h4>
                        ${filesTable('Cognitive complexity', q.mostComplex, ctx)}
                      </div>`
                    : ''
                }
                ${
                  q.mostDuplicated.length
                    ? html`<div>
                        <h4>Most duplicated files</h4>
                        ${filesTable('Duplicated lines', q.mostDuplicated, ctx)}
                      </div>`
                    : ''
                }
              </div>`
            : ''
        }`;
    })}
    <h3>Quality findings</h3>
    ${board('quality', side, results, ctx)}
  </section>`;
}

/** The licence findings' board, once the policy found something. */
function licencesSection(results: Partial<Record<(typeof CHECKS)[number], CheckResult>>, side: Side, ctx: HtmlReportContext): Raw | '' {
  if (!side.open.length && !side.suppressed.length) return '';
  return html`<section>
    <h2>Licences</h2>
    <p class="muted">${LICENCES_NOTE}</p>
    ${board('licences', side, results, ctx)}
  </section>`;
}

export function renderHtmlReport(
  results: Partial<Record<(typeof CHECKS)[number], CheckResult>>,
  s: SuppressionCheck,
  ctx: HtmlReportContext,
): string {
  const { security, quality, licences } = sides(s);
  ctx = { ...ctx, escalated: s.escalations?.byId ?? new Map() };
  const waiting = [...s.open, ...s.suppressed.map((x) => x.finding)].filter((f) => ctx.escalated!.has(f.id));
  const running = CHECKS.filter((c) => ctx.running?.[c] !== undefined);
  const rotate = security.open.filter((f) => f.rotate).length;
  const exploited = security.open.filter((f) => f.kev).length;
  const qualityHtml = qualitySection(results, quality, ctx);
  const licencesHtml = licencesSection(results, licences, ctx);
  const fixed = fixedSince(results);
  const problems = [
    ...s.unused.map((x) => html`<li><code>${x.id}</code>: matches no current finding (fixed, or the code changed): remove it</li>`),
    ...s.expired.map((x) => html`<li><code>${x.id}</code>: expired on ${x.expires}: the finding is open again</li>`),
    ...s.invalid.map((x) => html`<li><code>${String(x.suppression.id)}</code>: ignored, ${x.problem}</li>`),
    ...(s.escalations?.unused ?? []).map(
      (x) => html`<li><code>${x.id}</code> (escalation): matches no current finding (fixed, or the code changed): remove it</li>`,
    ),
    ...(s.escalations?.invalid ?? []).map(
      (x) => html`<li><code>${String(x.escalation.id)}</code> (escalation): ignored, ${x.problem}</li>`,
    ),
  ];

  const body = html`<header>
      <h1>Security report</h1>
      <p class="muted">
        Generated
        ${date(ctx.generatedAt)}${ctx.commit ? html` · ${ctx.branch ? html`<code>${ctx.branch}</code> at ` : ''}<code>${ctx.commit}</code>${ctx.dirty ? ' + uncommitted changes' : ''}` : ''}
        · <a href="findings.json">findings.json</a> · <a href="report.md">report.md</a>
      </p>
    </header>
    ${running.length ? html`<p class="banner running-banner" role="status">Running: ${running.map((c) => CHECK_NAMES[c].label).join(', ')}. This page reloads until they finish; until then their rows show the previous result.</p>` : ''}
    ${rotate ? html`<p class="banner rotate-banner"><strong>${rotate} secret(s) to rotate:</strong> the key's owner must revoke and replace it; deleting the copy is not enough.</p>` : ''}
    ${waiting.length ? html`<p class="banner escalated-banner"><strong>${waiting.length} escalated:</strong> waiting for a person (<a href="#escalated">see who and what</a>).</p>` : ''}
    ${exploited ? html`<p class="banner exploited-banner"><strong>${exploited} known to be exploited:</strong> ${KEV_NOTE}.</p>` : ''}
    <section class="tiles" aria-label="Open security findings by severity">
      ${SEVERITIES.map((sev) => html`<div class="tile sev-${sev}"><span class="n">${security.open.filter((f) => f.severity === sev).length}</span><span>${SEVERITY_LABEL[sev]}</span></div>`)}
    </section>
    <section>
      <h2>Checks</h2>
      ${checksTable(results, s, ctx)}
    </section>
    <section>
      <h2>${qualityHtml || licencesHtml ? 'Security findings' : 'Findings'}</h2>
      ${board('security', security, results, ctx)}
    </section>
    ${qualityHtml} ${licencesHtml}
    ${
      waiting.length
        ? html`<section id="escalated">
            <h2>Escalated <span class="muted">${waiting.length}</span></h2>
            <p class="muted">Waiting for a person, in <code>"escalations"</code> in scanboard.json.</p>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Issue</th>
                    <th scope="col">Owner</th>
                    <th scope="col">Since</th>
                    <th scope="col">Action</th>
                    <th scope="col">Status</th>
                  </tr>
                </thead>
                <tbody>
                  ${waiting.map((f) => {
                    const e = ctx.escalated!.get(f.id)!;
                    return html`<tr>
                      <td class="id">
                        <a href="#${f.id}"><code>${f.id}</code></a>
                      </td>
                      <td>${f.title}</td>
                      <td>${e.owner ?? '—'}</td>
                      <td>${e.since}</td>
                      <td>${e.action}</td>
                      <td>${s.suppressed.some((x) => x.finding.id === f.id) ? 'suppressed' : 'open'}</td>
                    </tr>`;
                  })}
                </tbody>
              </table>
            </div>
          </section>`
        : ''
    }
    ${
      fixed.length
        ? html`<section>
            <h2>Fixed since the previous run <span class="muted">${fixed.length}</span></h2>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Check</th>
                    <th scope="col">Issue</th>
                    <th scope="col">Where</th>
                    <th scope="col">Previous run</th>
                  </tr>
                </thead>
                <tbody>
                  ${fixed.map(
                    ({ finding: f, since }) =>
                      html`<tr>
                        <td class="id"><code>${f.id}</code></td>
                        <td><span class="sev sev-${f.severity}">${SEVERITY_LABEL[f.severity]}</span></td>
                        <td>${CHECK_NAMES[f.check].label}</td>
                        <td>${f.title}</td>
                        <td><code>${f.location}</code></td>
                        <td>${date(since.ranAt)}${since.commit ? html` <code>${since.commit}${since.dirty ? '+' : ''}</code>` : ''}</td>
                      </tr>`,
                  )}
                </tbody>
              </table>
            </div>
          </section>`
        : ''
    }
    ${
      problems.length
        ? html`<section>
            <h2>Problems in scanboard.json</h2>
            <ul class="problems">
              ${problems}
            </ul>
          </section>`
        : ''
    }`;

  const sha = (s: string) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;
  // img-src data: for the favicon, inline (the report is one file): a data: image runs no script
  const csp = `default-src 'none'; style-src ${sha(STYLE)}; script-src ${sha(SCRIPT)}; img-src data:; base-uri 'none'; form-action 'none'`;
  return `<!doctype html>
<html lang="en"${running.length ? ' data-running="true"' : ''}>
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${esc(csp)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report</title>
<link rel="icon" type="image/svg+xml" href="${ICON_DATA_URL}">
<style>${STYLE}</style>
</head>
<body>
<main>
${body.s}
</main>
<script>${SCRIPT}</script>
</body>
</html>
`;
}

// ---------- style and script: constants, so their hashes in the CSP are fixed

const STYLE = `
:root {
  color-scheme: light dark;
  --bg: #f7f7f8; --surface: #ffffff; --text: #1d1d21; --muted: #64646e; --border: #dcdce2; --accent: #2457d6;
  --critical: #c42b2b; --high: #d4630f; --medium: #a77b00; --low: #2a6fd6; --note: #6b6b75;
  --critical-bg: #fde8e8; --high-bg: #fdeedd; --medium-bg: #fbf3d5; --low-bg: #e4eefc; --note-bg: #ececef;
  --ok: #1f7a3d; --warn-bg: #fff6d6; --danger-bg: #fde8e8;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #141417; --surface: #1d1d22; --text: #e8e8ec; --muted: #9a9aa6; --border: #33333b; --accent: #7aa2ff;
    --critical: #ff7a7a; --high: #ffa25c; --medium: #e8c14a; --low: #7aa8ff; --note: #a0a0aa;
    --critical-bg: #3a1c1e; --high-bg: #3a2616; --medium-bg: #352d12; --low-bg: #1b2a44; --note-bg: #2a2a30;
    --ok: #5fcf85; --warn-bg: #3a3216; --danger-bg: #3a1c1e;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 24px 16px 64px; }
h1 { margin: 0 0 4px; font-size: 1.6rem; }
h2 { margin: 32px 0 12px; font-size: 1.15rem; }
a { color: var(--accent); }
code { font: 0.86em/1.4 ui-monospace, "Cascadia Code", Consolas, monospace; overflow-wrap: anywhere; }
td.id code { white-space: nowrap; overflow-wrap: normal; }
.muted { color: var(--muted); }
.banner { margin: 16px 0 0; padding: 10px 14px; border-radius: 8px; border: 1px solid var(--border); }
.running-banner { background: var(--warn-bg); }
.rotate-banner, .exploited-banner { background: var(--danger-bg); }
.escalated-banner { background: var(--warn-bg); }
.tiles { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-top: 20px; }
.tile { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid; border-radius: 8px; padding: 10px 12px; display: flex; flex-direction: column; }
.tile .n { font-size: 1.6rem; font-weight: 650; line-height: 1.2; }
.tile.sev-critical { border-left-color: var(--critical); } .tile.sev-high { border-left-color: var(--high); }
.tile.sev-medium { border-left-color: var(--medium); } .tile.sev-low { border-left-color: var(--low); } .tile.sev-note { border-left-color: var(--note); }
.table-wrap { overflow-x: auto; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; }
table { border-collapse: collapse; width: 100%; font-size: 0.92rem; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
tbody tr:last-child > * { border-bottom: 0; }
thead th { color: var(--muted); font-weight: 600; white-space: nowrap; }
.status { font-weight: 600; } .status.clean { color: var(--ok); } .status.findings { color: var(--critical); }
.status.error { color: var(--critical); } .status.skipped { color: var(--muted); }
.running { color: var(--medium); font-size: 0.85em; }
.partial { color: var(--medium); font-size: 0.85em; margin-top: 2px; }
.changes { color: var(--muted); font-size: 0.85em; margin-top: 2px; }
.new { font-size: 0.72rem; font-weight: 650; text-transform: uppercase; padding: 1px 6px; border-radius: 4px; color: var(--accent); background: var(--low-bg); }
.stale { font-size: 0.78em; padding: 1px 6px; border-radius: 4px; background: var(--warn-bg); color: var(--medium); }
.tabs { display: flex; gap: 4px; border-bottom: 1px solid var(--border); margin-bottom: 12px; }
.tabs button { background: none; border: 0; border-bottom: 2px solid transparent; padding: 8px 12px; color: var(--muted); font: inherit; cursor: pointer; }
.tabs button[aria-selected="true"] { color: var(--text); border-bottom-color: var(--accent); font-weight: 600; }
.filters { display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px; }
input[type="search"] { width: 100%; padding: 8px 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--text); font: inherit; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.chips-label { color: var(--muted); font-size: 0.85rem; min-width: 64px; }
.chip { font: inherit; font-size: 0.85rem; padding: 3px 10px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface); color: var(--muted); cursor: pointer; }
.chip[aria-pressed="true"] { color: var(--text); border-color: var(--accent); }
.chip .count { color: var(--muted); }
.toolbar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.toolbar .shown { margin-right: auto; }
.grouping { display: inline-flex; gap: 8px; align-items: center; font-size: 0.85rem; color: var(--muted); cursor: pointer; user-select: none; }
.grouping:has(input:checked) { color: var(--text); }
.grouping input { appearance: none; flex: none; position: relative; width: 32px; height: 18px; margin: 0; border-radius: 999px; background: var(--border); cursor: pointer; transition: background 0.15s; }
.grouping input::before { content: ''; position: absolute; top: 2px; left: 2px; width: 14px; height: 14px; border-radius: 50%; background: var(--surface); box-shadow: 0 1px 2px rgb(0 0 0 / 0.35); transition: transform 0.15s; }
.grouping input:checked { background: var(--accent); }
.grouping input:checked::before { transform: translateX(14px); }
.grouping input:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
@media (prefers-reduced-motion: reduce) { .grouping input, .grouping input::before { transition: none; } }
.group { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 6px; }
.group > summary { list-style: none; cursor: pointer; padding: 10px 12px; display: grid; grid-template-columns: auto 1fr; gap: 2px 10px; align-items: baseline; }
.group > summary::-webkit-details-marker { display: none; }
.group[open] > summary { border-bottom: 1px solid var(--border); }
.group > summary .title { font-weight: 600; overflow-wrap: anywhere; }
.group > summary .meta { grid-column: 2; color: var(--muted); font-size: 0.85rem; overflow-wrap: anywhere; }
.times { color: var(--muted); }
.members { padding: 8px 8px 2px; }
.group-actions { margin: 0 4px 8px; }
.board:not(.grouped) .group { background: none; border: 0; margin: 0; }
.board:not(.grouped) .group > summary, .board:not(.grouped) .group-actions { display: none; }
.board:not(.grouped) .members { padding: 0; }
button { font: inherit; }
.toolbar button, .actions button { font-size: 0.85rem; padding: 4px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface); color: var(--text); cursor: pointer; }
.toolbar button:hover, .actions button:hover, .chip:hover { border-color: var(--accent); }
.checks .rerun { margin-top: 4px; font-size: 0.8rem; padding: 2px 8px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface); color: var(--text); cursor: pointer; white-space: nowrap; }
.checks .rerun:hover { border-color: var(--accent); }
.finding { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 6px; }
.finding > summary { list-style: none; cursor: pointer; padding: 10px 12px; display: grid; grid-template-columns: auto 1fr; gap: 2px 10px; align-items: baseline; }
.finding > summary::-webkit-details-marker { display: none; }
.finding[open] > summary { border-bottom: 1px solid var(--border); }
.finding .title { font-weight: 600; overflow-wrap: anywhere; }
.finding .meta { grid-column: 2; color: var(--muted); font-size: 0.85rem; overflow-wrap: anywhere; }
.sev { font-size: 0.75rem; font-weight: 650; padding: 2px 8px; border-radius: 4px; white-space: nowrap; text-transform: uppercase; letter-spacing: 0.03em; }
.sev-critical.sev { color: var(--critical); background: var(--critical-bg); } .sev-high.sev { color: var(--high); background: var(--high-bg); }
.sev-medium.sev { color: var(--medium); background: var(--medium-bg); } .sev-low.sev { color: var(--low); background: var(--low-bg); }
.sev-note.sev { color: var(--note); background: var(--note-bg); }
.escalated { font-size: 0.72rem; font-weight: 650; text-transform: uppercase; padding: 1px 6px; border-radius: 4px; color: var(--medium); background: var(--medium-bg); }
.rotate, .exploited { font-size: 0.72rem; font-weight: 650; text-transform: uppercase; padding: 1px 6px; border-radius: 4px; color: var(--critical); background: var(--critical-bg); }
.body { padding: 10px 12px 12px; }
dl { display: grid; grid-template-columns: 90px 1fr; gap: 6px 12px; margin: 0; }
dt { color: var(--muted); font-size: 0.85rem; padding-top: 2px; }
dd { margin: 0; overflow-wrap: anywhere; }
dd.pre { white-space: pre-wrap; }
.actions { display: flex; gap: 8px; margin-top: 12px; }
.problems li { margin-bottom: 4px; }
h3 { margin: 24px 0 10px; font-size: 1rem; }
h4 { margin: 16px 0 8px; font-size: 0.92rem; color: var(--muted); font-weight: 600; }
.note { font-size: 0.85rem; margin: 6px 0 0; }
.measures th { width: 220px; font-weight: 500; }
.num { text-align: right; white-space: nowrap; }
.files { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 0 16px; }
.rating { display: inline-block; min-width: 1.8em; text-align: center; font-weight: 700; border-radius: 4px; padding: 0 6px; }
.rating-A, .rating-B { color: var(--ok); background: var(--note-bg); } .rating-C { color: var(--medium); background: var(--medium-bg); }
.rating-D { color: var(--high); background: var(--high-bg); } .rating-E { color: var(--critical); background: var(--critical-bg); }
@media (max-width: 640px) {
  .tiles { grid-template-columns: repeat(3, 1fr); }
  dl { grid-template-columns: 1fr; gap: 2px; } dd { margin-bottom: 8px; }
}
/* on paper: the light palette whatever the screen's (a dark one prints light text on white), no controls, what the
   boards show (the script opens the rule groups), compact, no card split across two pages */
@media print {
  :root {
    color-scheme: light;
    --bg: #ffffff; --surface: #ffffff; --text: #111114; --muted: #55555e; --border: #c8c8d0; --accent: #1f4fc0;
    --critical: #b3261e; --high: #b04f00; --medium: #7d5c00; --low: #1f5fbf; --note: #55555e;
    --critical-bg: #fde8e8; --high-bg: #fdeedd; --medium-bg: #fbf3d5; --low-bg: #e4eefc; --note-bg: #ececef;
    --ok: #1f7a3d; --warn-bg: #fff6d6; --danger-bg: #fde8e8;
  }
  @page { margin: 14mm 12mm; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { background: #fff; font-size: 10pt; line-height: 1.4; }
  main { max-width: none; padding: 0; }
  h1 { font-size: 16pt; } h2 { font-size: 13pt; margin: 18px 0 8px; } h3 { font-size: 11pt; margin: 14px 0 6px; }
  h2, h3, h4 { break-after: avoid; }
  a { color: inherit; text-decoration: none; }
  .tabs button[aria-selected="false"], .filters input, .filters .chips, .toolbar button, .grouping, .actions, .empty, .checks .rerun { display: none !important; }
  .tabs { border: 0; margin: 0; }
  .tabs button { padding: 0; border: 0; color: var(--text); }
  .filters { margin-bottom: 6px; }
  .tiles { gap: 6px; margin-top: 12px; }
  .tile { padding: 6px 10px; }
  .tile .n { font-size: 14pt; }
  .table-wrap { overflow: visible; border-radius: 4px; }
  table { font-size: 8.5pt; }
  th, td { padding: 4px 6px; }
  tr { break-inside: avoid; }
  .finding, .group { border-radius: 4px; margin-bottom: 4px; }
  .finding { break-inside: avoid; }
  .finding > summary, .group > summary { padding: 5px 8px; }
  .group > summary { break-after: avoid; }
  .body { padding: 6px 8px 8px; }
  /* a group's findings as rows under its heading; one with the group's title shows the rest of its line only, its
     new and rotate marks at the end */
  .members { padding: 0 0 0 12px; }
  .members .finding { border: 0; border-top: 1px solid var(--border); border-radius: 0; margin: 0; }
  .members .finding > summary { padding: 3px 8px; }
  .as-group > summary { grid-template-columns: auto 1fr auto; }
  .as-group > summary .meta { grid-column: 2; grid-row: 1; }
  .as-group > summary .title { grid-column: 3; grid-row: 1; font-size: 0; }
  .as-group > summary .title > span { font-size: 7pt; }
}
`;

const SCRIPT = `
(() => {
  // copy buttons: a finding's or group's ID and suppression entries, a check's re-run command (also without findings)
  async function copy(text, button) {
    try { await navigator.clipboard.writeText(text); }
    catch {
      const t = document.createElement('textarea');
      t.value = text; document.body.append(t); t.select(); document.execCommand('copy'); t.remove();
    }
    const was = button.textContent;
    button.textContent = 'Copied';
    setTimeout(() => (button.textContent = was), 1200);
  }
  document.addEventListener('click', (e) => {
    const b = e.target.closest('.finding button, .group-actions button, .checks .rerun');
    if (!b) return;
    if (b.dataset.copy) copy(b.dataset.copy, b);
    // an empty reason on purpose: the entry doesn't apply until someone writes why the finding is acceptable
    if (b.dataset.suppress) copy(JSON.stringify({ id: b.dataset.suppress, reason: '' }, null, 2), b);
  });

  // one board per list (security, quality), each with its own tab, text and chips; its filters live in the URL's
  // #fragment under its name (security's unprefixed), so a reload (or a bookmark) keeps them
  const boards = [...document.querySelectorAll('.board')].map((el) => ({
    el,
    key: el.dataset.board === 'security' ? '' : el.dataset.board + '-',
    items: [...el.querySelectorAll('.finding')],
    groups: [...el.querySelectorAll('.chips')],
    rules: [...el.querySelectorAll('.group')],
    toggle: el.querySelector('.grouping input'),
    grouped: true,
    q: el.querySelector('.q'),
    tab: 'open',
    text: '',
    off: {},
  }));
  if (!boards.length) return reloadWhileRunning();
  const items = boards.flatMap((b) => b.items);

  let p;
  try { p = new URLSearchParams(location.hash.slice(1)); } catch { p = new URLSearchParams(); }
  for (const b of boards) {
    if (p.get(b.key + 'tab') === 'suppressed') b.tab = 'suppressed';
    b.text = p.get(b.key + 'q') || '';
    b.grouped = p.get(b.key + 'grouped') !== '0';
    if (b.toggle) b.toggle.checked = b.grouped;
    for (const g of b.groups) b.off[g.dataset.filter] = new Set((p.get(b.key + g.dataset.filter + '-off') || '').split(',').filter(Boolean));
    b.q.value = b.text;
  }

  function save() {
    const p = new URLSearchParams();
    for (const b of boards) {
      if (b.tab !== 'open') p.set(b.key + 'tab', b.tab);
      if (b.text) p.set(b.key + 'q', b.text);
      if (!b.grouped) p.set(b.key + 'grouped', '0');
      for (const [k, v] of Object.entries(b.off)) if (v.size) p.set(b.key + k + '-off', [...v].join(','));
    }
    history.replaceState(null, '', p.toString() ? '#' + p.toString() : location.pathname);
  }

  function apply(b) {
    const needle = b.text.trim().toLowerCase();
    let shown = 0, inTab = 0;
    for (const el of b.items) {
      const tabOk = el.dataset.status === b.tab;
      if (tabOk) inTab++;
      const ok = tabOk && b.groups.every((g) => !b.off[g.dataset.filter].has(el.dataset[g.dataset.filter])) &&
        (!needle || el.querySelector('summary').textContent.toLowerCase().includes(needle) || el.querySelector('dl').textContent.toLowerCase().includes(needle));
      el.hidden = !ok;
      if (ok) shown++;
    }
    for (const t of b.el.querySelectorAll('[data-tab]')) t.setAttribute('aria-selected', String(t.dataset.tab === b.tab));
    for (const g of b.groups)
      for (const c of g.querySelectorAll('.chip')) {
        c.setAttribute('aria-pressed', String(!b.off[g.dataset.filter].has(c.dataset.value)));
        const n = b.items.filter((el) => el.dataset.status === b.tab && el.dataset[g.dataset.filter] === c.dataset.value).length;
        c.querySelector('.count').textContent = String(n);
      }
    // a rule's group: hidden when none of its findings is shown, opened by a search that matches inside it; with
    // "Group by rule" off, open and headless, its findings a flat list
    b.el.classList.toggle('grouped', b.grouped);
    for (const g of b.rules) {
      const members = [...g.querySelectorAll('.finding')];
      const visible = members.filter((el) => !el.hidden).length;
      g.hidden = visible === 0;
      g.querySelector('.times').textContent = '×' + (visible === members.length ? members.length : visible + ' of ' + members.length);
      if (!b.grouped || (needle && visible)) g.open = true;
    }
    b.el.querySelector('.shown').textContent = shown + ' of ' + inTab + ' shown';
    b.el.querySelector('.empty').hidden = shown > 0;
    save();
  }

  for (const b of boards) {
    for (const t of b.el.querySelectorAll('[data-tab]')) t.addEventListener('click', () => { b.tab = t.dataset.tab; apply(b); });
    for (const g of b.groups)
      g.addEventListener('click', (e) => {
        const c = e.target.closest('.chip');
        if (!c) return;
        const off = b.off[g.dataset.filter];
        off.has(c.dataset.value) ? off.delete(c.dataset.value) : off.add(c.dataset.value);
        apply(b);
      });
    b.q.addEventListener('input', () => { b.text = b.q.value; apply(b); });
    if (b.toggle)
      b.toggle.addEventListener('change', () => {
        // the groups' own state kept while they're flattened, given back when they return
        for (const g of b.rules) {
          if (b.grouped) g.dataset.was = g.open ? 'open' : '';
          else g.open = g.dataset.was === 'open';
        }
        b.grouped = b.toggle.checked;
        apply(b);
      });
    b.el.querySelector('.expand').addEventListener('click', () => [...b.rules, ...b.items].forEach((el) => { if (!el.hidden) el.open = true; }));
    b.el.querySelector('.collapse').addEventListener('click', () => {
      b.items.forEach((el) => (el.open = false));
      if (b.grouped) b.rules.forEach((g) => (g.open = false));
    });
  }

  // open findings, and groups, stay open across the reloads of a running scan
  const rules = boards.flatMap((b) => b.rules);
  try {
    const open = new Set(JSON.parse(sessionStorage.getItem('scanboard-open') || '[]'));
    for (const el of items) if (open.has(el.id)) el.open = true;
    const openRules = new Set(JSON.parse(sessionStorage.getItem('scanboard-open-groups') || '[]'));
    for (const g of rules) if (openRules.has(g.dataset.key)) g.open = true;
  } catch {}
  // a link to one finding (report.html#codeql-1a2b3c4d): opened, on its board's tab
  if (location.hash.length > 1 && !location.hash.includes('=')) {
    const target = items.find((el) => el.id === decodeURIComponent(location.hash.slice(1)));
    const b = target && boards.find((x) => x.items.includes(target));
    if (b) {
      target.open = true;
      b.tab = target.dataset.status;
      const g = target.closest('.group');
      if (g) g.open = true;
    }
  }
  document.addEventListener('toggle', (e) => {
    const c = e.target.classList;
    if (printing) return; // the groups print opens are given back after
    try {
      if (c && c.contains('finding')) sessionStorage.setItem('scanboard-open', JSON.stringify(items.filter((el) => el.open).map((el) => el.id)));
      // a flattened board opens its groups itself: that isn't the reader's choice to keep
      if (c && c.contains('group') && boards.find((b) => b.rules.includes(e.target))?.grouped) {
        const open = boards.filter((b) => b.grouped).flatMap((b) => b.rules).filter((g) => g.open);
        sessionStorage.setItem('scanboard-open-groups', JSON.stringify(open.map((g) => g.dataset.key)));
      }
    } catch {}
  }, true);

  // on paper, what each board shows: its rule groups opened (a closed one prints its heading only), closed again after
  let printing = false;
  let closed = [];
  window.addEventListener('beforeprint', () => {
    printing = true;
    closed = rules.filter((g) => !g.open && !g.hidden);
    for (const g of closed) g.open = true;
  });
  window.addEventListener('afterprint', () => {
    for (const g of closed) g.open = false;
    closed = [];
    // after the toggle events those changes queue
    setTimeout(() => (printing = false));
  });

  for (const b of boards) apply(b);
  reloadWhileRunning();

  function reloadWhileRunning() {
    if (document.documentElement.dataset.running === 'true') setTimeout(() => location.reload(), 5000);
  }
})();
`;
