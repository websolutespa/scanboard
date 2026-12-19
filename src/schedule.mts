/**
 * The scheduled workflow `scanboard init --schedule` writes (.github/workflows/scanboard-schedule.yml): eol and audit
 * every few days, whose findings change with no code change (dates pass, advisories are published), and `scanboard
 * notify` on what's new. Not a gate: findings never fail it; a check that can't run is told, as new findings are.
 *
 * - **Every N days** (SCANBOARD_EVERY_DAYS, a repository variable; 7 without it): the cron fires daily and a first job,
 *   a few seconds long, decides whether N days have passed since the last run that kept its results. Cron alone can't
 *   say "every 10 days".
 * - **The previous run** is an artifact (scanboard-previous: each check's checks/<check>.known.json), kept 90 days and
 *   fetched by run ID: GitHub's cache drops an entry unused for 7 days, which a weekly run would miss. A run whose
 *   notification failed keeps nothing, so the next one (the day after) tells the same findings again.
 * - **The tools** the projects' audits need, and only those: corepack for pnpm and yarn, bun, uv, the .NET SDK
 *   (global.json's when there is one), PHP with Composer. Actions pinned to commit SHAs, scanboard to this version.
 */

export type ScheduleTool = 'corepack' | 'bun' | 'uv' | 'dotnet' | 'php';

export interface ScheduleOptions {
  /** scanboard's version, pinned in the workflow */
  version: string;
  tools: ReadonlySet<ScheduleTool>;
  /** global.json, relative to the repository root, when the .NET SDK version is pinned there */
  globalJson?: string;
  /** the repository's folder name: spreads the cron's minute so a fleet of repositories doesn't fire at once */
  repository: string;
}

/** corepack's release out two weeks or more (as `pnpm pins` waits for the images): 0.37.0 is from 2026-12-05 */
export const COREPACK_VERSION = '0.36.0';

export const SCHEDULE_FILE = '.github/workflows/scanboard-schedule.yml';
export const DEFAULT_EVERY_DAYS = 7;

/** The actions the workflow uses, pinned to their release's commit (the tag in the comment). */
export const SCHEDULE_ACTIONS = {
  checkout: 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1',
  setupNode: 'actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0',
  setupBun: 'oven-sh/setup-bun@0c5077e51419868618aeaa5fe8019c62421857d6 # v2.2.0',
  setupUv: 'astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2',
  setupDotnet: 'actions/setup-dotnet@0f4a354dd5547a28c70b7853dbd95d5b67886e73 # v6.1.0',
  setupPhp: 'shivammathur/setup-php@eb7c497e18156a6bbabfef1d3a82760b9eda3962 # 2.40.0',
  download: 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2',
  upload: 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2',
} as const;

/**
 * A YAML double-quoted string: a value from the repository (a folder's name) stays one value, whatever its `#`, `: `,
 * quotes or line breaks. JSON's escapes are YAML's; past ASCII everything is escaped too, as YAML 1.1 parsers break
 * lines at NEL and the Unicode separators: by code point, as YAML takes no surrogate halves (\U for past U+FFFF).
 */
export function yamlQuoted(s: string): string {
  return JSON.stringify(s).replace(/[\u007f-\u{10ffff}]/gu, (c) => {
    const p = c.codePointAt(0)!;
    return p > 0xffff ? `\\U${p.toString(16).padStart(8, '0')}` : `\\u${p.toString(16).padStart(4, '0')}`;
  });
}

/** A minute and an hour (03:00–06:59 UTC) from the repository's name: the same at each init, different across them. */
export function cronOf(repository: string): string {
  let h = 2166136261;
  for (const c of repository) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  return `${h % 60} ${3 + ((h >>> 8) % 4)} * * *`;
}

export function scheduleWorkflow(o: ScheduleOptions): string {
  const a = SCHEDULE_ACTIONS;
  const scanboard = `npx --yes @websolutespa/scanboard@${o.version}`;
  const data = '"$RUNNER_TEMP/scanboard"';
  const tools: string[] = [];
  if (o.tools.has('corepack'))
    tools.push(
      `      # pnpm and yarn at the version each project's packageManager names (corepack isn't in Node from 25 on)`,
      `      - run: npm install --global corepack@${COREPACK_VERSION} && corepack enable pnpm yarn`,
    );
  if (o.tools.has('bun')) tools.push(`      - uses: ${a.setupBun}`);
  if (o.tools.has('uv')) tools.push(`      - uses: ${a.setupUv}`);
  if (o.tools.has('dotnet'))
    tools.push(
      `      - uses: ${a.setupDotnet}`,
      `        with:`,
      o.globalJson ? `          global-json-file: ${yamlQuoted(o.globalJson)}` : `          dotnet-version: '10.0.x'`,
    );
  if (o.tools.has('php'))
    tools.push(
      `      - uses: ${a.setupPhp}`,
      `        with:`,
      `          php-version: '8.4'`,
      `          tools: composer:v2`,
      `          coverage: none`,
    );

  return `# scanboard's scheduled run (scanboard init --schedule, scanboard ${o.version}): eol and audit, whose findings change with
# no code change (dates pass, advisories are published), every SCANBOARD_EVERY_DAYS days (a repository variable, under
# Settings > Secrets and variables > Actions > Variables; ${DEFAULT_EVERY_DAYS} without it). What's new since the previous run, and a
# check that couldn't run, open a GitHub issue (then comment it while it's open) and go to the webhook in the
# SCANBOARD_WEBHOOK_URL secret, if there is one: a Teams workflow or Slack (counts, IDs and the run's link only).
# The details: report.html in the run's artifacts. Not a gate: findings never fail it.
#
# The cron fires daily: the first job, a few seconds long, decides whether the days have passed since the last run.
# The previous run's results are an artifact, kept 90 days. Actions > scanboard schedule > Run workflow runs it now.
# In a public repository, everything here is public, and GitHub turns a schedule off after 60 days without activity.
name: scanboard schedule

on:
  schedule:
    - cron: '${cronOf(o.repository)}'
  workflow_dispatch:

permissions: {}

concurrency:
  group: scanboard-schedule
  cancel-in-progress: false

jobs:
  due:
    runs-on: ubuntu-latest
    permissions:
      actions: read
    outputs:
      due: \${{ steps.due.outputs.due }}
      previous: \${{ steps.due.outputs.previous }}
    steps:
      - id: due
        env:
          GH_TOKEN: \${{ github.token }}
          EVERY_DAYS: \${{ vars.SCANBOARD_EVERY_DAYS || '${DEFAULT_EVERY_DAYS}' }}
          EVENT: \${{ github.event_name }}
        run: |
          # the newest previous run still kept: its workflow run and when
          last=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=scanboard-previous&per_page=100" \\
            --jq '[.artifacts[] | select(.expired | not)] | max_by(.created_at) // empty | "\\(.workflow_run.id) \\(.created_at)"')
          due=true
          if [ "$EVENT" = schedule ] && [ -n "$last" ]; then
            age=$(( $(date +%s) - $(date -d "\${last#* }" +%s) ))
            # an hour's slack: the cron fires a little late or early
            [ "$age" -ge $(( EVERY_DAYS * 86400 - 3600 )) ] || due=false
          fi
          echo "previous=\${last%% *}" >> "$GITHUB_OUTPUT"
          echo "due=$due" >> "$GITHUB_OUTPUT"
          echo "every $EVERY_DAYS days; the previous run: \${last:-none}; due: $due"

  scan:
    needs: due
    if: needs.due.outputs.due == 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      actions: read
      issues: write
    steps:
      - uses: ${a.checkout}
        with:
          persist-credentials: false
      - uses: ${a.setupNode}
        with:
          node-version: lts/*
${tools.length ? `${tools.join('\n')}\n` : ''}      - name: the previous run's results
        if: needs.due.outputs.previous != ''
        uses: ${a.download}
        with:
          name: scanboard-previous
          run-id: \${{ needs.due.outputs.previous }}
          github-token: \${{ github.token }}
          path: \${{ runner.temp }}/scanboard/security/checks
      # findings exit 1, a check that couldn't run 2: notify tells both
      - name: eol and audit
        run: ${scanboard} eol audit --data-dir ${data} || true
        env:
          COREPACK_ENABLE_DOWNLOAD_PROMPT: '0'
      - name: notify
        run: ${scanboard} notify eol audit --issue --data-dir ${data}
        env:
          GITHUB_TOKEN: \${{ github.token }}
          SCANBOARD_WEBHOOK_URL: \${{ secrets.SCANBOARD_WEBHOOK_URL }}
      # only once told: a run that couldn't notify keeps nothing, so the next one tells the same again
      - name: keep the results for the next run
        uses: ${a.upload}
        with:
          name: scanboard-previous
          path: \${{ runner.temp }}/scanboard/security/checks/*.known.json
          retention-days: 90
          if-no-files-found: ignore
      - name: the report
        if: always()
        uses: ${a.upload}
        with:
          name: scanboard-report
          path: |
            \${{ runner.temp }}/scanboard/security/report.html
            \${{ runner.temp }}/scanboard/security/findings.json
          retention-days: 30
          if-no-files-found: ignore
`;
}
