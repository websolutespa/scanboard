/**
 * `scanboard notify` (src/notify.mts, src/notify-run.mts): what a run has to tell from findings.json, the Markdown, the
 * webhook's body by its host, the GitHub issue opened or commented; GitHub and the webhook answered by a fake fetch.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  digestOf,
  headline,
  ISSUE_LABEL,
  ISSUE_MARKER,
  markdown,
  notifyIssue,
  plainText,
  postWebhook,
  webhookBody,
  webhookKind,
  worthTelling,
  type FindingsJson,
} from '../src/notify.mjs';
import { runScript, tempDir, tempRepo } from './harness.mjs';

const since = { ranAt: Date.UTC(2026, 11, 11) };
/** A run of eol (one new finding of two), audit (failed) and semgrep (compared, nothing new), codeql not run. */
const sample = (): FindingsJson => ({
  generatedAt: '2026-12-18T05:17:00.000Z',
  commit: '0123456789abcdef',
  branch: 'main',
  checks: [
    { check: 'eol', status: 'findings', changes: { since, new: ['eol-11111111'] } },
    { check: 'audit', status: 'error', reason: 'pnpm audit: the registry answered 503' },
    { check: 'semgrep', status: 'findings', changes: { since, new: [] } },
    { check: 'codeql', status: 'not-run' },
  ],
  open: [
    { id: 'eol-22222222', check: 'eol', severity: 'medium', title: 'PHP 8.1 is past its end of life', location: 'composer.json' },
    { id: 'eol-11111111', check: 'eol', severity: 'high', title: 'Node.js 20 | past its end of life', location: '.nvmrc', new: true },
    { id: 'semgrep-33333333', check: 'semgrep', severity: 'low', title: 'a pattern', location: 'src/a.ts:3' },
  ],
  fixed: [{ id: 'eol-44444444', check: 'eol' }],
});
const where = { repository: 'acme/shop', link: 'https://github.com/acme/shop/actions/runs/42' };

describe('what a run has to tell', () => {
  it('the new open findings, most severe first, and the checks that failed; of the checks that ran, or those named', () => {
    const d = digestOf(sample());
    expect(d.checks).toEqual(['eol', 'audit', 'semgrep']);
    expect(d.fresh.map((f) => f.id)).toEqual(['eol-11111111']);
    expect(d.failed).toEqual([{ check: 'audit', reason: 'pnpm audit: the registry answered 503' }]);
    expect(d).toMatchObject({ open: 3, fixed: 1, uncompared: [] });
    expect(worthTelling(d)).toBe(true);
    expect(headline(d)).toBe("1 new finding (1 high); audit couldn't run");

    const semgrep = digestOf(sample(), ['semgrep']);
    expect(semgrep).toMatchObject({ checks: ['semgrep'], fresh: [], failed: [], open: 1, fixed: 0 });
    expect(worthTelling(semgrep)).toBe(false);
    expect(headline(semgrep)).toBe('nothing new');
  });

  it('a first run (no previous one to compare with): nothing is new, and that is said', () => {
    const first = sample();
    first.checks = [{ check: 'eol', status: 'findings' }];
    first.open = first.open.map(({ new: _, ...f }) => f);
    const d = digestOf(first);
    expect(worthTelling(d)).toBe(false);
    expect(d.uncompared).toEqual(['eol']);
    expect(markdown(d, where)).toMatch(/No previous run of eol to compare with: from the next run on, what's new is told\.\n$/);
  });

  it('the Markdown: titles and locations (pipes escaped), the failure with its reason, the counts, the link', () => {
    expect(markdown(digestOf(sample()), where)).toBe(`### scanboard: 1 new finding (1 high); audit couldn't run

acme/shop, main at 0123456: eol, audit, semgrep · [the run](https://github.com/acme/shop/actions/runs/42)

| Severity | Check | ID | Finding |
| --- | --- | --- | --- |
| high | eol | \`eol-11111111\` | Node.js 20 \\| past its end of life: .nvmrc |

**audit** couldn't run: pnpm audit: the registry answered 503

3 open findings, 1 resolved since the previous run. The details: report.html in the run’s artifacts.
`);
  });

  it("a title's backslash, star or tag stays text in the table: escaped before its pipe is", () => {
    const odd = sample();
    odd.open[1] = { ...odd.open[1], title: 'C:\\x\\|y *z* <b>', location: 'src\\a_b.ts' };
    expect(markdown(digestOf(odd), where)).toContain(
      '| high | eol | `eol-11111111` | C:\\\\x\\\\\\|y \\*z\\* &lt;b&gt;: src\\\\a\\_b.ts |',
    );
  });

  it("the webhook's words: counts, IDs and the link, never a title or a location", () => {
    const many = sample();
    many.open = Array.from({ length: 23 }, (_, i) => ({
      id: `eol-${String(i).padStart(8, '0')}`,
      check: 'eol',
      severity: 'low' as const,
      title: 'secret title',
      location: 'secret/place',
      new: true,
    }));
    const text = plainText(digestOf(many), where);
    expect(text).toMatch(/^scanboard, acme\/shop \(main\): 23 new findings \(23 low\); audit couldn't run\. New: eol-00000000, /);
    expect(text).toMatch(/eol-00000019 and 3 more\. 23 open findings, 1 resolved\.$/);
    expect(text).not.toMatch(/secret|503/);
  });

  it('the body by the host: Slack, a Teams workflow (an Adaptive Card), anything else plain JSON', () => {
    const d = digestOf(sample());
    expect(webhookKind('https://hooks.slack.com/services/T0/B0/x')).toBe('slack');
    expect(webhookKind('https://prod-12.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x')).toBe('teams');
    expect(webhookKind('https://default0a1b.2c.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/x')).toBe(
      'teams',
    );
    expect(webhookKind('https://chat.example.test/hook')).toBe('generic');

    expect(webhookBody('https://hooks.slack.com/services/x', d, where)).toEqual({
      text: `${plainText(d, where)} <https://github.com/acme/shop/actions/runs/42|The run>`,
    });
    const teams = webhookBody('https://x.logic.azure.com/workflows/y', d, where) as {
      type: string;
      attachments: { contentType: string; content: { type: string; body: { text: string }[]; actions: { url: string }[] } }[];
    };
    expect(teams.type).toBe('message');
    expect(teams.attachments[0].contentType).toBe('application/vnd.microsoft.card.adaptive');
    expect(teams.attachments[0].content.type).toBe('AdaptiveCard');
    expect(teams.attachments[0].content.body.map((b) => b.text)).toEqual([
      "scanboard, acme/shop: 1 new finding (1 high); audit couldn't run",
      plainText(d, where),
    ]);
    expect(teams.attachments[0].content.actions[0].url).toBe(where.link);
    expect(webhookBody('https://chat.example.test/hook', d, where)).toEqual({
      text: plainText(d, where),
      repository: 'acme/shop',
      branch: 'main',
      commit: '0123456789abcdef',
      run: where.link,
      new: [{ id: 'eol-11111111', check: 'eol', severity: 'high' }],
      failed: ['audit'],
      open: 3,
      fixed: 1,
    });
  });
});

/** A fetch answering from `answer`, recording each request. */
function server(answer: (url: string, init: RequestInit) => Response) {
  const requests: { url: string; method: string; body?: unknown; auth?: string }[] = [];
  const fetchImpl = (async (input: string | URL, init: RequestInit = {}) => {
    const headers = (init.headers ?? {}) as Record<string, string>;
    requests.push({
      url: String(input),
      method: init.method ?? 'GET',
      body: typeof init.body === 'string' ? JSON.parse(init.body) : undefined,
      auth: headers.Authorization,
    });
    return answer(String(input), init);
  }) as typeof fetch;
  return { fetchImpl, requests };
}

describe('sending', () => {
  const gh = { api: 'https://api.github.com', repository: 'acme/shop', token: 'ghs_test' };

  const LABELS = [{ name: 'bug' }, { name: ISSUE_LABEL }];

  it('the issue: none open with the marker and the label, so one is opened, labelled; one open (on the second page), so it is commented', async () => {
    const none = server((_url, init) =>
      init.method === 'POST'
        ? Response.json({ html_url: 'https://github.com/acme/shop/issues/7', labels: [{ name: ISSUE_LABEL }] }, { status: 201 })
        : Response.json([{ number: 3, html_url: 'x', body: 'someone else’s', labels: LABELS }]),
    );
    expect(await notifyIssue(gh, 'the digest', none.fetchImpl)).toEqual({ url: 'https://github.com/acme/shop/issues/7', opened: true });
    expect(none.requests.map((r) => `${r.method} ${r.url}`)).toEqual([
      'GET https://api.github.com/repos/acme/shop/issues?state=open&labels=scanboard&per_page=100&page=1',
      'POST https://api.github.com/repos/acme/shop/issues',
    ]);
    expect(none.requests[0].auth).toBe('Bearer ghs_test');
    const opened = none.requests[1].body as { title: string; body: string; labels: string[] };
    expect(opened.title).toBe('scanboard: new findings');
    expect(opened.body).toMatch(new RegExp(`^${ISSUE_MARKER}\\nthe digest\\n---\\nscanboard keeps this issue`));
    expect(opened.labels).toEqual([ISSUE_LABEL]);

    const full = Array.from({ length: 100 }, (_, i) => ({ number: 100 + i, html_url: 'x', body: null, labels: LABELS }));
    const kept = server((url, init) => {
      if (init.method === 'POST') return Response.json({}, { status: 201 });
      if (url.endsWith('page=1')) return Response.json(full);
      return Response.json([
        { number: 9, html_url: 'pr', body: ISSUE_MARKER, labels: LABELS, pull_request: {} },
        { number: 8, html_url: 'https://github.com/acme/shop/issues/8', body: `${ISSUE_MARKER}\nolder`, labels: LABELS },
      ]);
    });
    expect(await notifyIssue(gh, 'the digest', kept.fetchImpl)).toEqual({ url: 'https://github.com/acme/shop/issues/8', opened: false });
    expect(kept.requests.at(-1)).toMatchObject({
      method: 'POST',
      url: 'https://api.github.com/repos/acme/shop/issues/8/comments',
      body: { body: 'the digest' },
    });
  });

  it("never an outsider's issue holding the marker: without the label it isn't the one kept", async () => {
    // GitHub filters by the label; were an unlabelled issue answered anyway, it still isn't taken
    const planted = server((_url, init) =>
      init.method === 'POST'
        ? Response.json({ html_url: 'https://github.com/acme/shop/issues/12', labels: [ISSUE_LABEL] }, { status: 201 })
        : Response.json([
            { number: 11, html_url: 'https://github.com/acme/shop/issues/11', body: `${ISSUE_MARKER}\nmine now`, labels: [] },
            { number: 10, html_url: 'https://github.com/acme/shop/issues/10', body: ISSUE_MARKER },
          ]),
    );
    expect(await notifyIssue(gh, 'the digest', planted.fetchImpl)).toEqual({ url: 'https://github.com/acme/shop/issues/12', opened: true });
    expect(planted.requests.map((r) => `${r.method} ${r.url}`)).not.toContainEqual(expect.stringMatching(/issues\/1[01]\/comments/));
  });

  it('the label dropped by GitHub (a token that may not set it): told, as the next run would open another', async () => {
    const dropped = server((_url, init) =>
      init.method === 'POST'
        ? Response.json({ html_url: 'https://github.com/acme/shop/issues/7', labels: [] }, { status: 201 })
        : Response.json([]),
    );
    expect(await notifyIssue(gh, 'the digest', dropped.fetchImpl)).toBe(
      'GitHub opened https://github.com/acme/shop/issues/7 but dropped its "scanboard" label (the token can\'t set labels): label it, or the next run opens another',
    );
  });

  it("refused: the permission it needs; the webhook's answer, never its URL", async () => {
    const refused = server(() => new Response('Resource not accessible by integration', { status: 403 }));
    expect(await notifyIssue(gh, 'x', refused.fetchImpl)).toBe(
      'GitHub refused to list the issues (403): the token needs "issues: write" on acme/shop',
    );
    const url = 'https://hooks.slack.com/services/T0/B0/secretpart';
    const d = digestOf(sample());
    expect(await postWebhook(url, d, where, server(() => new Response('', { status: 200 })).fetchImpl)).toBeUndefined();
    expect(await postWebhook(url, d, where, server(() => new Response('invalid_token', { status: 403 })).fetchImpl)).toBe(
      'the webhook answered 403: invalid_token',
    );
    const down = server(() => {
      throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
    });
    expect(await postWebhook(url, d, where, down.fetchImpl)).toBe('hooks.slack.com unreachable (ENOTFOUND)');
  });
});

describe('scanboard notify', () => {
  afterEach(() => vi.unstubAllGlobals());
  const GITHUB = {
    GITHUB_TOKEN: 'ghs_test',
    GH_TOKEN: undefined,
    GITHUB_REPOSITORY: 'acme/shop',
    GITHUB_SERVER_URL: 'https://github.com',
    GITHUB_RUN_ID: '42',
    GITHUB_API_URL: undefined,
  };
  const NONE = {
    GITHUB_TOKEN: undefined,
    GH_TOKEN: undefined,
    GITHUB_REPOSITORY: undefined,
    GITHUB_SERVER_URL: undefined,
    GITHUB_RUN_ID: undefined,
    GITHUB_STEP_SUMMARY: undefined,
    SCANBOARD_WEBHOOK_URL: undefined,
  };
  const notify = (cwd: string, argv: string[] = [], env: Record<string, string | undefined> = {}) =>
    runScript('notify-run', { cwd, argv: ['notify', ...argv], env: { SCANBOARD_DATA_DIR: undefined, ...NONE, ...env } });
  /** a repository whose last run wrote `findings` */
  const ran = (findings: FindingsJson | string = sample(), files: Record<string, string> = {}) => {
    const repo = tempRepo(files);
    mkdirSync(join(repo, '.scanboard', 'security'), { recursive: true });
    writeFileSync(
      join(repo, '.scanboard', 'security', 'findings.json'),
      typeof findings === 'string' ? findings : JSON.stringify(findings),
    );
    return repo;
  };
  const answering = () => {
    const seen: { url: string; method: string; body: unknown }[] = [];
    vi.stubGlobal('fetch', async (input: string | URL, init: RequestInit = {}) => {
      const url = String(input);
      seen.push({ url, method: init.method ?? 'GET', body: typeof init.body === 'string' ? JSON.parse(init.body) : undefined });
      if (url.startsWith('https://api.github.com/') && init.method !== 'POST') return Response.json([]);
      if (url.startsWith('https://api.github.com/'))
        return Response.json({ html_url: 'https://github.com/acme/shop/issues/7', labels: [{ name: 'scanboard' }] }, { status: 201 });
      return new Response('ok');
    });
    return seen;
  };

  it('on GitHub Actions: the Markdown on the output and in the job summary, the issue opened, the webhook posted', async () => {
    const summary = join(tempDir(), 'summary.md');
    const repo = ran(sample(), { '.env.local': 'SCANBOARD_WEBHOOK_URL=https://hooks.slack.com/services/T0/B0/secretpart\n' });
    const seen = answering();
    const r = await notify(repo, ['eol', 'audit', '--issue'], { ...GITHUB, GITHUB_STEP_SUMMARY: summary });
    expect(r.code).toBe(0);
    const md = markdown(digestOf(sample(), ['eol', 'audit']), where);
    expect(readFileSync(summary, 'utf8')).toBe(md);
    expect(r.out).toContain(md.trimEnd());
    expect(r.out).toMatch(
      /✔ GitHub issue opened: https:\/\/github\.com\/acme\/shop\/issues\/7\n✔ webhook \(hooks\.slack\.com\): 1 new finding \(1 high\); audit couldn't run$/,
    );
    expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual([
      'GET https://api.github.com/repos/acme/shop/issues?state=open&labels=scanboard&per_page=100&page=1',
      'POST https://api.github.com/repos/acme/shop/issues',
      'POST https://hooks.slack.com/services/T0/B0/secretpart',
    ]);
    expect(`${r.out}${r.err}`).not.toMatch(/secretpart|ghs_test/);
  });

  it('nothing new and every check ran: the Markdown only, nothing sent, exit 0', async () => {
    const repo = ran();
    const seen = answering();
    const r = await notify(repo, ['semgrep', '--issue'], { ...GITHUB, SCANBOARD_WEBHOOK_URL: 'https://hooks.slack.com/services/x' });
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/^### scanboard: nothing new\n/);
    expect(seen).toEqual([]);
  });

  it('locally: printed; a webhook that refuses or a URL that is not one: exit 2, the URL never printed', async () => {
    const repo = ran();
    vi.stubGlobal('fetch', async () => new Response('no', { status: 404 }));
    const local = await notify(repo, [], { SCANBOARD_WEBHOOK_URL: 'https://chat.example.test/hook/secretpart' });
    expect(local.code).toBe(2);
    expect(local.out).toMatch(
      /^### scanboard: 1 new finding \(1 high\); audit couldn't run\n\n[^\n]+, main at 0123456: eol, audit, semgrep\n/,
    );
    expect(local.err).toBe('✖ webhook (chat.example.test): the webhook answered 404: no');
    const bad = await notify(repo, [], { SCANBOARD_WEBHOOK_URL: 'not a url secretpart' });
    expect(bad.code).toBe(2);
    expect(bad.err).toBe("✖ webhook: SCANBOARD_WEBHOOK_URL (in the environment) isn't an http(s) URL");
    expect(`${local.out}${local.err}${bad.out}${bad.err}`).not.toMatch(/secretpart/);
  });

  it("no results, results that are not scanboard's, no token for --issue, a check that is none: exit 2", async () => {
    const empty = tempRepo();
    expect((await notify(empty)).err).toMatch(/^No results \(.*findings\.json\): the checks didn't run, or wrote nothing/);
    const broken = ran('{"open": []}');
    const b = await notify(broken);
    expect(b.code).toBe(2);
    expect(b.err).toMatch(/is not scanboard's findings \(no generatedAt\)/);
    const r = await notify(ran(), ['--issue'], { GITHUB_REPOSITORY: 'acme/shop' });
    expect(r.code).toBe(2);
    expect(r.err).toBe("--issue: GITHUB_TOKEN isn't set (GitHub Actions sets both, given the token)");
    const typo = await notify(ran(), ['eol', 'audits']);
    expect(typo.code).toBe(2);
    expect(typo.err).toMatch(/^Not a check: audits \(/);
    const none = await notify(ran(), ['codeql']);
    expect(none.code).toBe(2);
    expect(none.err).toBe('No check has a result in findings.json: nothing to tell about.');
  });
});
