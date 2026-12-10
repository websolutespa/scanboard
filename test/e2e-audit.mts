/**
 * The audit check end to end, from dist/: each sample assembled by make.mts, `scanboard audit` run in it (and
 * `scanboard eol` where a case says what it expects), the result checked. Run by CI on Linux and Windows, and by hand
 * before a release:
 *
 *   pnpm build && pnpm e2e:audit               # every case
 *   pnpm e2e:audit node-npm                     # some of them
 *
 * Needs the network (the registries answer the audits) and the tools of each case: npm; yarn 1 for `node-yarn`;
 * corepack enabled for `node-yarn-berry` (it fetches the yarn 4 its packageManager names); bun 1.2.15 or later for
 * `node-bun`; pnpm and the .NET SDK (8 or later) for `mixed`; Composer 2.6 or later (and PHP) for `php-composer`.
 * Counts aren't checked, since a newly published advisory adds findings: known advisories are, with their IDs (a
 * public API), area and package manager. The same npm advisory has the same ID through npm, pnpm, yarn and bun: every
 * node case checks `audit-aa7c1914`.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { CheckResult } from '../src/findings.mjs';

const repo = join(import.meta.dirname, '..');
const cli = join(repo, 'dist', 'cli.mjs');

interface Case {
  /** a sample in test/fixtures/ */
  sample: string;
  /** what `tool` must name (each project's tool) */
  tools: RegExp[];
  /** finding ID → its area and package */
  expect: Record<string, { area: 'prod-dependency' | 'dev-dependency'; ecosystem: string; name: string }>;
  /** then `scanboard eol` in the same sample: finding ID → its rule and file (needs endoflife.date) */
  eol?: Record<string, { rule: string; file: string }>;
}

const CASES: Case[] = [
  {
    sample: 'node-npm',
    tools: [/^npm \d+\./],
    expect: {
      'audit-7bd4dcd7': { area: 'prod-dependency', ecosystem: 'npm', name: 'express' }, // direct
      'audit-aa7c1914': { area: 'prod-dependency', ecosystem: 'npm', name: 'qs' }, // transitive, through express
      'audit-0755dbcf': { area: 'dev-dependency', ecosystem: 'npm', name: 'lodash' },
    },
  },
  // the same dependencies through yarn 1, yarn 4 (corepack, from packageManager) and bun: the same IDs as npm's
  ...(
    [
      ['node-yarn', /^yarn 1\./],
      ['node-yarn-berry', /^yarn 4\./],
      ['node-bun', /^bun 1\./],
    ] as const
  ).map(([sample, tool]): Case => ({
    sample,
    tools: [tool],
    expect: {
      'audit-7bd4dcd7': { area: 'prod-dependency', ecosystem: 'npm', name: 'express' },
      'audit-aa7c1914': { area: 'prod-dependency', ecosystem: 'npm', name: 'qs' },
      'audit-0755dbcf': { area: 'dev-dependency', ecosystem: 'npm', name: 'lodash' },
    },
  })),
  {
    sample: 'mixed',
    tools: [/pnpm \d+\./, /\.NET SDK \d+\./],
    expect: {
      'audit-aa7c1914': { area: 'prod-dependency', ecosystem: 'npm', name: 'qs' }, // the same ID as through npm
      'audit-ad5d12e8': { area: 'prod-dependency', ecosystem: 'nuget', name: 'Newtonsoft.Json' },
      'audit-a2438034': { area: 'dev-dependency', ecosystem: 'nuget', name: 'System.Text.Json' }, // test project only
    },
    // .NET 8 ended on 2026-11-10: the API targets net8.0
    eol: { 'eol-8e928e66': { rule: 'eol/dotnet', file: 'api/Shop.Api/Shop.Api.csproj' } },
  },
  {
    sample: 'php-composer',
    tools: [/^Composer 2\.\d+/],
    expect: {
      'audit-b067a158': { area: 'prod-dependency', ecosystem: 'packagist', name: 'guzzlehttp/guzzle' }, // GHSA, direct
      // FriendsOfPHP's, then GitHub's too: one finding, by its GHSA (an advisory with a CVE only: composer.test.ts)
      'audit-f5e55a43': { area: 'dev-dependency', ecosystem: 'packagist', name: 'twig/twig' },
      'audit-2ace8ac4': { area: 'prod-dependency', ecosystem: 'packagist', name: 'swiftmailer/swiftmailer' }, // abandoned
    },
  },
];

const only = process.argv.slice(2);
const unknown = only.filter((s) => !CASES.some((c) => c.sample === s));
if (unknown.length) {
  console.error(`Unknown case: ${unknown.join(', ')}. Cases: ${CASES.map((c) => c.sample).join(', ')}`);
  process.exit(2);
}
if (!existsSync(cli)) {
  console.error('No dist/cli.mjs: pnpm build first.');
  process.exit(2);
}

function check(c: Case): string[] {
  const dir = join(tmpdir(), 'scanboard-e2e', c.sample);
  const made = spawnSync(process.execPath, ['--import', 'tsx', join(repo, 'test', 'fixtures', 'make.mts'), c.sample, dir], {
    cwd: repo,
    encoding: 'utf8',
  });
  if (made.status !== 0) return [`assembling the sample failed: ${made.stderr || made.stdout}`];
  const ran = spawnSync(process.execPath, [cli, 'audit'], { cwd: dir, encoding: 'utf8', timeout: 10 * 60_000 });
  process.stdout.write(ran.stdout ?? '');
  process.stderr.write(ran.stderr ?? '');
  // 1: open findings, as expected
  if (ran.status !== 1) return [`scanboard audit exited ${ran.status}, expected 1 (open findings)`];
  let result: CheckResult;
  try {
    result = JSON.parse(readFileSync(join(dir, '.scanboard', 'security', 'checks', 'audit.json'), 'utf8')) as CheckResult;
  } catch (e) {
    return [`no audit result: ${(e as Error).message}`];
  }
  const problems: string[] = [];
  if (result.status !== 'findings') problems.push(`status ${result.status}, expected findings`);
  // a reason on a findings status: a project couldn't be audited
  if (result.reason) problems.push(`a project wasn't audited: ${result.reason}`);
  for (const t of c.tools) if (!t.test(result.tool ?? '')) problems.push(`tool "${result.tool ?? ''}" doesn't match ${t}`);
  for (const [id, want] of Object.entries(c.expect)) {
    const f = result.findings.find((x) => x.id === id);
    if (!f) problems.push(`${id} (${want.name}) missing`);
    else if (f.area !== want.area || f.package?.ecosystem !== want.ecosystem || f.package?.name !== want.name)
      problems.push(`${id}: ${f.package?.ecosystem}/${f.package?.name} ${f.area}, expected ${want.ecosystem}/${want.name} ${want.area}`);
  }
  if (!problems.length) console.log(`\n✔ ${c.sample}: ${result.findings.length} findings, ${result.tool}`);
  if (c.eol) {
    const eol = spawnSync(process.execPath, [cli, 'eol'], { cwd: dir, encoding: 'utf8', timeout: 5 * 60_000 });
    process.stdout.write(eol.stdout ?? '');
    process.stderr.write(eol.stderr ?? '');
    if (eol.status !== 1) return [...problems, `scanboard eol exited ${eol.status}, expected 1 (open findings)`];
    const found = (JSON.parse(readFileSync(join(dir, '.scanboard', 'security', 'checks', 'eol.json'), 'utf8')) as CheckResult).findings;
    for (const [id, want] of Object.entries(c.eol)) {
      const f = found.find((x) => x.id === id);
      if (!f) problems.push(`${id} (${want.rule} in ${want.file}) missing`);
      else if (f.rule !== want.rule || f.file !== want.file)
        problems.push(`${id}: ${f.rule} in ${f.file}, expected ${want.rule} in ${want.file}`);
    }
    if (!problems.length) console.log(`✔ ${c.sample}, eol: ${found.length} findings`);
  }
  return problems;
}

let failed = false;
for (const c of CASES.filter((x) => !only.length || only.includes(x.sample))) {
  console.log(`\n▶ ${c.sample}`);
  const problems = check(c);
  if (problems.length) {
    failed = true;
    console.error(`\n✘ ${c.sample}:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
  }
}
process.exit(failed ? 1 : 0);
