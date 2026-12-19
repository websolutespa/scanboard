/**
 * Assembles one sample project from test/fixtures/<name>/ into a folder of its own, ready to scan end to end:
 *
 *   pnpm fixtures                      # list the samples
 *   pnpm fixtures python-uv            # into <OS temp>/scanboard-fixtures/scanboard-fixture-python-uv, and print it
 *   pnpm fixtures python-uv <folder>   # into that folder (new, or one this script made before)
 *
 * The samples' manifests and lockfiles are stored as `*.fixture` (requirements.txt.fixture, uv.lock.fixture…), so that
 * no tool recognises them in this repository: GitHub's dependency graph would raise Dependabot alerts for their
 * deliberately old packages, and scanboard's own detection would count them as projects. Here they get their real
 * names back, and the folder becomes a git repository with one commit, as scanboard expects.
 *
 * A sample that leaks a key (mixed) holds only the placeholder __SCANBOARD_FAKE_KEY__: here it becomes a random value,
 * written to .env.local too and committed where the placeholder was, so gitleaks finds an own secret to rotate. No
 * key, fake or not, is ever stored in this repository. Its Dockerfile has no .dockerignore, so the image built from it
 * carries .env.local and .git: the image secret scan finds the key there too.
 *
 * node-npm and mixed have a Dockerfile (stored as Dockerfile.fixture), for the image checks: `--build`, then eol, scout
 * or trivy, and secrets. The default folder's name, scanboard-fixture-<name>, is the image's: scanboard-fixture-mixed
 * says where it came from in `docker image ls`, where mixed:latest wouldn't.
 *
 * iac is a deployment (Kubernetes, a Helm chart, Terraform, Compose), deliberately insecure, for the iac check: stored
 * as *.fixture too, so that the iac check of this repository doesn't report it. images is a deployment's images past
 * their end of life (Compose, Kubernetes, Helm), for eol against the real catalogue (test/e2e-audit.mts).
 *
 * Then, from that folder: `node <this repository>/dist/cli.mjs init` and a scan (after `pnpm build`), or the packed
 * tarball installed there.
 */
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, existsSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const here = import.meta.dirname;
const samples = readdirSync(here, { withFileTypes: true })
  .filter((e) => e.isDirectory())
  .map((e) => e.name)
  .sort();
const [name, dest] = process.argv.slice(2);
if (!name || !samples.includes(name)) {
  console.error(`Usage: pnpm fixtures <sample> [<folder>]\n\nSamples: ${samples.join(', ')}`);
  process.exit(name ? 2 : 0);
}

const target = resolve(dest ?? join(tmpdir(), 'scanboard-fixtures', `scanboard-fixture-${name}`));
/** marks a folder this script made: the only kind it replaces */
const MARKER = '.scanboard-fixture';
if (existsSync(target) && readdirSync(target).length && !existsSync(join(target, MARKER))) {
  console.error(`${target} exists and wasn't made by this script: choose an empty or new folder.`);
  process.exit(2);
}
rmSync(target, { recursive: true, force: true });
cpSync(join(here, name), target, { recursive: true });

// the real names back, and the fake key where its placeholder is
const PLACEHOLDER = '__SCANBOARD_FAKE_KEY__';
const key = `shopkey_${randomBytes(16).toString('hex')}`;
let keyUsed = false;
const restore = (dir: string) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, e.name);
    if (e.isDirectory()) restore(path);
    else {
      const text = readFileSync(path, 'utf8');
      if (text.includes(PLACEHOLDER)) {
        writeFileSync(path, text.replaceAll(PLACEHOLDER, key));
        keyUsed = true;
      }
      if (e.name.endsWith('.fixture')) renameSync(path, path.slice(0, -'.fixture'.length));
    }
  }
};
restore(target);
// where secrets belong, git-ignored: the copy in the code is the leak
if (keyUsed) writeFileSync(join(target, '.env.local'), `SHOP_API_KEY=${key}\n`);
writeFileSync(join(target, MARKER), `made by test/fixtures/make.mts from the ${name} sample\n`);
writeFileSync(join(target, '.gitignore'), `${MARKER}\n.env.local\n.scanboard/\n.venv/\n__pycache__/\nbin/\nobj/\nnode_modules/\n`);

const git = (...args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.name=scanboard fixtures', '-c', 'user.email=fixtures@example.invalid', ...args], {
    cwd: target,
    encoding: 'utf8',
  });
  if (r.status !== 0) {
    console.error(`git ${args.join(' ')} failed: ${r.stderr}`);
    process.exit(1);
  }
};
git('init', '-q');
git('add', '-A');
git('commit', '-q', '-m', `${name} sample`);
console.log(target);
