/**
 * The iac check end to end, from dist/: the `iac` sample assembled by make.mts, `scanboard iac` run in it with the
 * pinned Trivy image, the result checked. Its point is scanboard's own Compose checks (rules/compose): a Rego rule
 * that doesn't compile, or matches nothing, is dropped by Trivy without an error, which a recorded report can't show.
 * And the Compose schema must keep Trivy's generic YAML scanner off the other files: without it, the Kubernetes
 * manifest is read as plain YAML and its findings are gone. Run by CI on Linux, and by hand after changing a rule or
 * moving Trivy's pin:
 *
 *   pnpm build && pnpm e2e:iac
 *
 * Needs Docker with Linux containers (Trivy's image is pulled once; no network inside the container).
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { CheckResult } from '../src/findings.mjs';

const repo = join(import.meta.dirname, '..');
const cli = join(repo, 'dist', 'cli.mjs');

/** every Compose finding the sample must give, and no other: ID → rule and line (as test/iac.test.ts pins them) */
const COMPOSE: Record<string, string> = {
  'iac-b607fa88': 'SB-COMPOSE-0001 docker-compose.yml:9',
  'iac-9a8d33a4': 'SB-COMPOSE-0002 docker-compose.yml:12',
  'iac-54a7de43': 'SB-COMPOSE-0002 docker-compose.yml:24',
  'iac-717ae15a': 'SB-COMPOSE-0003 docker-compose.yml:29',
  'iac-3ef5a846': 'SB-COMPOSE-0003 docker-compose.yml:10',
  'iac-2f550072': 'SB-COMPOSE-0003 docker-compose.yml:18',
  'iac-97f3eae9': 'SB-COMPOSE-0004 docker-compose.yml:31',
  'iac-533f205d': 'SB-COMPOSE-0004 docker-compose.yml:32',
  'iac-8411be07': 'SB-COMPOSE-0004 docker-compose.yml:15',
  'iac-a2c496b4': 'SB-COMPOSE-0005 docker-compose.yml:20',
  'iac-ba2af654': 'SB-COMPOSE-0006 docker-compose.yml:27',
  'iac-f0b5c277': 'SB-COMPOSE-0006 docker-compose.yml:15',
  'iac-d6ee8233': 'SB-COMPOSE-0007 docker-compose.yml:53',
  'iac-3a2fc931': 'SB-COMPOSE-0007 docker-compose.yml:71',
  'iac-6d54269f': 'SB-COMPOSE-0007 docker-compose.yml:74',
  'iac-94defb56': 'SB-COMPOSE-0008 docker-compose.yml:50',
  'iac-409b98f2': 'SB-COMPOSE-0008 docker-compose.yml:66',
  'iac-867c451d': 'SB-COMPOSE-0009 docker-compose.yml:68',
  'iac-f2fbdbc1': 'SB-COMPOSE-0009 docker-compose.yml:62',
  'iac-31a8460d': 'SB-COMPOSE-0009 docker-compose.yml:61',
};
/** the other kinds' files, each with at least this many findings: what the YAML scanner mustn't take away */
const OTHERS: Record<string, number> = {
  'deploy/k8s/web.yaml': 20,
  'deploy/helm/shop/templates/deployment.yaml': 10,
  'infra/main.tf': 10,
};

if (!existsSync(cli)) {
  console.error('No dist/cli.mjs: pnpm build first.');
  process.exit(2);
}

function check(): string[] {
  const dir = join(tmpdir(), 'scanboard-e2e', 'iac');
  const made = spawnSync(process.execPath, ['--import', 'tsx', join(repo, 'test', 'fixtures', 'make.mts'), 'iac', dir], {
    cwd: repo,
    encoding: 'utf8',
  });
  if (made.status !== 0) return [`assembling the sample failed: ${made.stderr || made.stdout}`];
  const ran = spawnSync(process.execPath, [cli, 'iac'], { cwd: dir, encoding: 'utf8', timeout: 10 * 60_000 });
  process.stdout.write(ran.stdout ?? '');
  process.stderr.write(ran.stderr ?? '');
  // 1: open findings, as expected
  if (ran.status !== 1) return [`scanboard iac exited ${ran.status}, expected 1 (open findings)`];
  let result: CheckResult;
  try {
    result = JSON.parse(readFileSync(join(dir, '.scanboard', 'security', 'checks', 'iac.json'), 'utf8')) as CheckResult;
  } catch (e) {
    return [`no iac result: ${(e as Error).message}`];
  }
  const problems: string[] = [];
  if (result.status !== 'findings') problems.push(`status ${result.status}, expected findings: ${result.reason ?? ''}`);
  if (!/Compose/.test(result.target) || !/scanboard's for Compose/.test(result.target))
    problems.push(`target "${result.target}" doesn't name Compose`);
  const compose = result.findings.filter((f) => f.rule.startsWith('SB-COMPOSE-'));
  for (const [id, want] of Object.entries(COMPOSE)) {
    const f = compose.find((x) => x.id === id);
    if (!f) problems.push(`${id} (${want}) missing`);
    else if (`${f.rule} ${f.location}` !== want) problems.push(`${id}: ${f.rule} ${f.location}, expected ${want}`);
  }
  for (const f of compose.filter((x) => !(x.id in COMPOSE))) problems.push(`unexpected ${f.id}: ${f.rule} ${f.location}`);
  for (const [file, least] of Object.entries(OTHERS)) {
    const n = result.findings.filter((f) => f.file === file).length;
    if (n < least) problems.push(`${file}: ${n} findings, expected at least ${least}`);
  }
  if (!problems.length) console.log(`\n✔ iac: ${result.findings.length} findings, ${compose.length} of them Compose, ${result.tool}`);
  return problems;
}

const problems = check();
if (problems.length) console.error(`\n✘ iac:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
process.exit(problems.length ? 1 : 0);
