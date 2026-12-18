/**
 * `scanboard notify`: what the last run found that's new since the run before it, and the checks that couldn't run
 * (src/notify.mts), told where someone sees it. Run after the checks, by the scheduled workflow `scanboard init
 * --schedule` writes; locally, it prints.
 *
 *   scanboard notify                 # the Markdown on the output (and in the job summary on GitHub Actions)
 *   scanboard notify eol audit       # about these checks only (default: every check with a result)
 *   scanboard notify --issue         # also a GitHub issue, opened or commented (GITHUB_TOKEN, GITHUB_REPOSITORY)
 *
 * SCANBOARD_WEBHOOK_URL (environment, .env.local or .env), when set: the webhook gets counts, IDs and the run's link.
 * Nothing is sent when there's nothing new and every check ran. Exit code: 0 told (or nothing to tell) · 2 no
 * findings.json, or a notification couldn't be sent.
 */
import { appendFileSync, existsSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseArgs } from 'node:util';
import { readFindingsFile } from './assessment-write.mjs';
import { CHECKS } from './findings.mjs';
import { envSecret, loadProjectOrExit } from './config.mjs';
import { digestOf, headline, markdown, notifyIssue, postWebhook, worthTelling, type FindingsJson, type Where } from './notify.mjs';

export const WEBHOOK_ENV = 'SCANBOARD_WEBHOOK_URL';

const USAGE = `Usage: scanboard notify [checks…] [--issue]

  What the last run found that's new since the run before it, and the checks that couldn't run: as Markdown on the
  output (and in the job summary on GitHub Actions). When there's something to tell:
  --issue      a GitHub issue: opened, or commented while it's open (GITHUB_TOKEN with "issues: write", GITHUB_REPOSITORY)
  ${WEBHOOK_ENV} (environment, .env.local or .env), when set: a Teams workflow, Slack or any webhook gets
               counts, IDs and the run's link, never the findings' titles
  checks       only these (default: every check with a result in findings.json)
  -h, --help`;

let parsed: { values: { issue?: boolean; help?: boolean }; positionals: string[] };
try {
  parsed = parseArgs({
    args: process.argv.slice(3),
    options: { issue: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
    allowPositionals: true,
  });
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (parsed.values.help) {
  console.log(USAGE);
  process.exit(0);
}
const unknown = parsed.positionals.filter((c) => !(CHECKS as readonly string[]).includes(c));
if (unknown.length) {
  console.error(`Not a check: ${unknown.join(', ')} (${CHECKS.join(', ')})\n\n${USAGE}`);
  process.exit(2);
}

const project = loadProjectOrExit();
const { root } = project;
const env = process.env;
const github =
  parsed.values.issue &&
  (() => {
    const token = env.GITHUB_TOKEN ?? env.GH_TOKEN;
    const repository = env.GITHUB_REPOSITORY;
    if (!token || !repository) {
      console.error(`--issue: ${!token ? 'GITHUB_TOKEN' : 'GITHUB_REPOSITORY'} isn't set (GitHub Actions sets both, given the token)`);
      process.exit(2);
    }
    return { api: env.GITHUB_API_URL ?? 'https://api.github.com', repository, token };
  })();

const jsonPath = join(project.dirs.security, 'findings.json');
if (!existsSync(jsonPath)) {
  console.error(`No results (${jsonPath}): the checks didn't run, or wrote nothing; see their output above.`);
  process.exit(2);
}
const data = readFindingsFile(jsonPath);
if ('problem' in data) {
  console.error(data.problem);
  process.exit(2);
}
const digest = digestOf(data as unknown as FindingsJson, parsed.positionals.length ? parsed.positionals : undefined);
const where: Where = {
  repository: env.GITHUB_REPOSITORY ?? basename(root),
  link:
    env.GITHUB_SERVER_URL && env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID
      ? `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`
      : undefined,
};
const text = markdown(digest, where);
console.log(text);
if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, text);

if (!digest.checks.length) {
  console.error('No check has a result in findings.json: nothing to tell about.');
  process.exit(2);
}
if (!worthTelling(digest)) process.exit(0);

let failed = false;
if (github) {
  const r = await notifyIssue(github, text);
  if (typeof r === 'string') {
    console.error(`✖ GitHub issue: ${r}`);
    failed = true;
  } else console.log(`✔ GitHub issue ${r.opened ? 'opened' : 'commented'}: ${r.url}`);
}
const webhook = envSecret(root, WEBHOOK_ENV);
if (webhook) {
  let url: URL | undefined;
  try {
    url = new URL(webhook.value);
  } catch {
    // never echoed: the URL is the secret
  }
  if (!url || !/^https?:$/.test(url.protocol)) {
    console.error(`✖ webhook: ${WEBHOOK_ENV} (in ${webhook.source}) isn't an http(s) URL`);
    failed = true;
  } else {
    const why = await postWebhook(url.href, digest, where);
    if (why) {
      console.error(`✖ webhook (${url.host}): ${why}`);
      failed = true;
    } else console.log(`✔ webhook (${url.host}): ${headline(digest)}`);
  }
}
process.exit(failed ? 2 : 0);
