/**
 * What a run has to tell, and where it's told (`scanboard notify`, src/notify-run.mts): the open findings new since the
 * check's previous run, and the checks that failed (a failed check is never silence). Pure but for the requests, which
 * take a fetch to test with.
 *
 * - **Markdown**, with each finding's title and location: the output, the job summary, the GitHub issue. On GitHub it's
 *   seen by whoever sees the repository, its lockfiles included.
 * - **A webhook** (Teams workflow, Slack, or any URL): counts, IDs and the run's link only, never a title: the message
 *   leaves for another service.
 * - **A GitHub issue**: opened at the first run with something to tell, then commented while it stays open (a comment
 *   notifies whoever watches it). Closing it is "handled": the next new findings open another.
 */
import type { Changes, CheckResult, SecurityFinding, Severity } from './findings.mjs';
import { mdEscape, SEVERITIES } from './findings.mjs';

/** findings.json, as much of it as a notification reads. */
export interface FindingsJson {
  generatedAt: string;
  commit?: string;
  branch?: string;
  checks: (Pick<CheckResult, 'check' | 'reason'> & {
    status: CheckResult['status'] | 'not-run';
    changes?: Pick<Changes, 'new' | 'since'>;
  })[];
  open: (Pick<SecurityFinding, 'id' | 'check' | 'severity' | 'title' | 'location'> & { new?: boolean })[];
  fixed?: Pick<SecurityFinding, 'id' | 'check'>[];
}

export interface Digest {
  /** the checks this digest is about */
  checks: string[];
  fresh: FindingsJson['open'];
  failed: { check: string; reason: string }[];
  /** checks that ran to the end with no previous run to compare with: nothing of theirs can be new yet */
  uncompared: string[];
  open: number;
  fixed: number;
  commit?: string;
  branch?: string;
}

/** Whether a digest is worth a notification: something new, or a check that couldn't run. */
export const worthTelling = (d: Digest) => d.fresh.length > 0 || d.failed.length > 0;

/** What the run found for these checks (default: every check with a result in it). */
export function digestOf(findings: FindingsJson, only?: readonly string[]): Digest {
  const ran = findings.checks.filter((c) => c.status !== 'not-run' && (!only || only.includes(c.check)));
  const checks: string[] = ran.map((c) => c.check);
  const ofThese = <T extends { check: string }>(xs: T[]) => xs.filter((x) => checks.includes(x.check));
  const open = ofThese(findings.open);
  const rank = (s: Severity) => SEVERITIES.indexOf(s);
  return {
    checks,
    fresh: open.filter((f) => f.new).sort((a, b) => rank(a.severity) - rank(b.severity) || a.id.localeCompare(b.id)),
    failed: ran.filter((c) => c.status === 'error').map((c) => ({ check: c.check, reason: c.reason ?? 'no reason given' })),
    uncompared: ran.filter((c) => (c.status === 'clean' || c.status === 'findings') && !c.changes).map((c) => c.check),
    open: open.length,
    fixed: ofThese(findings.fixed ?? []).length,
    commit: findings.commit,
    branch: findings.branch,
  };
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** "2 high, 1 low" */
const bySeverity = (fs: Digest['fresh']) =>
  SEVERITIES.map((s) => [s, fs.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n)
    .map(([s, n]) => `${n} ${s}`)
    .join(', ');

/** The headline: "3 new findings (1 critical, 2 high); audit couldn't run". */
export function headline(d: Digest): string {
  const parts = [];
  if (d.fresh.length) parts.push(`${plural(d.fresh.length, 'new finding')} (${bySeverity(d.fresh)})`);
  if (d.failed.length) parts.push(`${d.failed.map((f) => f.check).join(' and ')} couldn't run`);
  return parts.length ? parts.join('; ') : 'nothing new';
}

export interface Where {
  /** owner/name on GitHub, else the repository's folder */
  repository: string;
  /** the run's page, on GitHub Actions */
  link?: string;
}

// a title or a location comes from the scanned repository: its backslashes, pipes, stars and tags are text
const cell = mdEscape;

/** The Markdown: for the output, the job summary and the GitHub issue. */
export function markdown(d: Digest, where: Where): string {
  const at = [d.branch, d.commit?.slice(0, 7)].filter(Boolean).join(' at ');
  const lines = [
    `### scanboard: ${headline(d)}`,
    '',
    `${where.repository}${at ? `, ${at}` : ''}: ${d.checks.join(', ') || 'no check'}${where.link ? ` · [the run](${where.link})` : ''}`,
  ];
  if (d.fresh.length)
    lines.push(
      '',
      '| Severity | Check | ID | Finding |',
      '| --- | --- | --- | --- |',
      ...d.fresh.map((f) => `| ${f.severity} | ${f.check} | \`${f.id}\` | ${cell(f.title)}: ${cell(f.location)} |`),
    );
  for (const f of d.failed) lines.push('', `**${f.check}** couldn't run: ${cell(f.reason)}`);
  const tail = [`${plural(d.open, 'open finding')}`];
  if (d.fixed) tail.push(`${d.fixed} resolved since the previous run`);
  lines.push('', `${tail.join(', ')}.${where.link ? ' The details: report.html in the run’s artifacts.' : ''}`);
  if (d.uncompared.length)
    lines.push('', `No previous run of ${d.uncompared.join(' and ')} to compare with: from the next run on, what's new is told.`);
  return `${lines.join('\n')}\n`;
}

const MAX_IDS = 20;
/** The webhook's words: counts, IDs and the link, no title or location. */
export function plainText(d: Digest, where: Where): string {
  const ids = d.fresh.slice(0, MAX_IDS).map((f) => f.id);
  const more = d.fresh.length > MAX_IDS ? ` and ${d.fresh.length - MAX_IDS} more` : '';
  return [
    `scanboard, ${where.repository}${d.branch ? ` (${d.branch})` : ''}: ${headline(d)}.`,
    ids.length ? `New: ${ids.join(', ')}${more}.` : '',
    `${plural(d.open, 'open finding')}${d.fixed ? `, ${d.fixed} resolved` : ''}.`,
  ]
    .filter(Boolean)
    .join(' ');
}

export type WebhookKind = 'teams' | 'slack' | 'generic';
/** Teams' workflows (Power Automate) and Slack's incoming webhooks by their hosts; anything else gets plain JSON. */
export function webhookKind(url: string): WebhookKind {
  const host = new URL(url).hostname.toLowerCase();
  if (host === 'hooks.slack.com') return 'slack';
  if (host.endsWith('.logic.azure.com') || host.endsWith('.powerplatform.com')) return 'teams';
  return 'generic';
}

/** The body for the webhook's kind. */
export function webhookBody(url: string, d: Digest, where: Where): unknown {
  const text = plainText(d, where);
  switch (webhookKind(url)) {
    case 'slack':
      return { text: where.link ? `${text} <${where.link}|The run>` : text };
    case 'teams':
      return {
        type: 'message',
        attachments: [
          {
            contentType: 'application/vnd.microsoft.card.adaptive',
            contentUrl: null,
            content: {
              $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
              type: 'AdaptiveCard',
              version: '1.4',
              body: [
                { type: 'TextBlock', text: `scanboard, ${where.repository}: ${headline(d)}`, weight: 'Bolder', wrap: true },
                { type: 'TextBlock', text, wrap: true },
              ],
              ...(where.link ? { actions: [{ type: 'Action.OpenUrl', title: 'The run', url: where.link }] } : {}),
            },
          },
        ],
      };
    default:
      return {
        text,
        repository: where.repository,
        branch: d.branch,
        commit: d.commit,
        run: where.link,
        new: d.fresh.map(({ id, check, severity }) => ({ id, check, severity })),
        failed: d.failed.map((f) => f.check),
        open: d.open,
        fixed: d.fixed,
      };
  }
}

const unreachable = (url: string, e: unknown) => {
  const cause = (e as { cause?: { code?: string } }).cause?.code ?? (e as Error).message;
  return `${new URL(url).host} unreachable (${cause})`;
};
const answered = async (r: Response) =>
  `answered ${r.status}${await r.text().then(
    (t) => (t ? `: ${t.slice(0, 200)}` : ''),
    () => '',
  )}`;

/** Posts the digest to the webhook: undefined when sent, else why not. The URL itself is never in the message. */
export async function postWebhook(url: string, d: Digest, where: Where, fetchImpl: typeof fetch = fetch): Promise<string | undefined> {
  try {
    const r = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(webhookBody(url, d, where)),
      signal: AbortSignal.timeout(30_000),
    });
    return r.ok ? undefined : `the webhook ${await answered(r)}`;
  } catch (e) {
    return unreachable(url, e);
  }
}

/** Marks the issue scanboard keeps, in its body (invisible on GitHub). */
export const ISSUE_MARKER = '<!-- scanboard:notify -->';
/**
 * The label of the issue scanboard keeps. Anyone can write the marker in an issue of a public repository, but GitHub
 * drops the labels of whoever opens an issue without triage or write access: only one the repository's people (or its
 * workflow) labelled is taken.
 */
export const ISSUE_LABEL = 'scanboard';
export const ISSUE_TITLE = 'scanboard: new findings';

/** An issue, as much of it as the REST API's answer gives and scanboard reads. */
interface Issue {
  number: number;
  html_url: string;
  body?: string | null;
  labels?: (string | { name?: string })[];
  pull_request?: unknown;
}

const labelled = (i: Issue) => !!i.labels?.some((l) => (typeof l === 'string' ? l : l.name) === ISSUE_LABEL);

export interface GitHub {
  /** https://api.github.com, or GITHUB_API_URL on GitHub Enterprise Server */
  api: string;
  /** owner/name */
  repository: string;
  token: string;
}

/**
 * The open issue scanboard keeps, commented; or a new one. The issue's URL (and whether it's new), or why not. Found by
 * its marker and its label (ISSUE_LABEL), whoever opened it (the workflow's token, or a person's): never an outsider's
 * issue holding the marker, nor a flood of them hiding the real one, as GitHub lists the labelled issues only.
 */
export async function notifyIssue(
  gh: GitHub,
  body: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{ url: string; opened: boolean } | string> {
  const base = `${gh.api.replace(/\/+$/, '')}/repos/${gh.repository}`;
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${gh.token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'Content-Type': 'application/json',
  };
  const call = async (path: string, init: RequestInit = {}) =>
    fetchImpl(`${base}${path}`, { headers, signal: AbortSignal.timeout(30_000), ...init });
  const refused = async (what: string, r: Response) =>
    r.status === 403 || r.status === 404
      ? `GitHub refused to ${what} (${r.status}): the token needs "issues: write" on ${gh.repository}`
      : `GitHub ${await answered(r)} to ${what}`;
  try {
    let kept: { number: number; html_url: string } | undefined;
    for (let page = 1; page <= 10 && !kept; page++) {
      const r = await call(`/issues?state=open&labels=${ISSUE_LABEL}&per_page=100&page=${page}`);
      if (!r.ok) return await refused('list the issues', r);
      const issues = (await r.json()) as Issue[];
      kept = issues.find((i) => !i.pull_request && i.body?.includes(ISSUE_MARKER) && labelled(i));
      if (issues.length < 100) break;
    }
    if (kept) {
      const r = await call(`/issues/${kept.number}/comments`, { method: 'POST', body: JSON.stringify({ body }) });
      if (!r.ok) return await refused('comment the issue', r);
      return { url: kept.html_url, opened: false };
    }
    const footer =
      '\n---\nscanboard keeps this issue: each scheduled run with something new comments here. Close it once handled: the next new findings open another.';
    const r = await call('/issues', {
      method: 'POST',
      body: JSON.stringify({ title: ISSUE_TITLE, body: `${ISSUE_MARKER}\n${body}${footer}`, labels: [ISSUE_LABEL] }),
    });
    if (!r.ok) return await refused('open an issue', r);
    const opened = (await r.json()) as Issue;
    // GitHub drops a label the token may not set, without an error: the next run, not finding the issue, would open another
    if (!labelled(opened))
      return `GitHub opened ${opened.html_url} but dropped its "${ISSUE_LABEL}" label (the token can't set labels): label it, or the next run opens another`;
    return { url: opened.html_url, opened: true };
  } catch (e) {
    return unreachable(gh.api, e);
  }
}
