#!/usr/bin/env node
/**
 * The `scanboard` command.
 *
 *   scanboard [checks…] [--build] [--image <name>] [--report-only]   the checks, in parallel, and the report (run.mts):
 *                                                                    audit, eol, image, secrets, iac, semgrep, codeql, sonarqube
 *   scanboard tool <gitleaks|semgrep|codeql|sonarqube> [options]     one scanner on its own, with all its options
 *   scanboard init [--skill | --plugin] [--schedule]                 set up the current project
 *   scanboard doctor                                                 check this machine and the project's setup
 *   scanboard sbom [--out <folder>] [--upload]                       a CycloneDX SBOM per project, and to Dependency-Track (sbom-run.mts)
 *   scanboard assessment [--open]                                    the report for stakeholders (assessment-run.mts)
 *   scanboard notify [checks…] [--issue]                             what's new since the previous run, told (notify-run.mts)
 *   scanboard --version | -v                                         this scanboard's version (anywhere on the line)
 *
 * `--data-dir <folder>`, anywhere on the line of every command but init: the folder for all output in place of dataDir
 * (.scanboard), relative to where scanboard starts. Outside the project, scanboard changes nothing in it: nothing to
 * git-ignore, no config needed. Taken out of the arguments here and handed on as SCANBOARD_DATA_DIR, absolute, so
 * every command and the processes they start see it. init has its own --data-dir: the dataDir of the config it writes.
 * `--tmp`: the same, in <temporary folder>/scanboard/<project folder name>-<6 hex of its path> (config.mts tmpDataDir).
 */
// first, before anything is started: programs from PATH only, never the scanned repository's (program-lookup.mts)
import './program-lookup.mjs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { DATA_DIR_ENV, findRoot, SCANBOARD_VERSION, scannerArgs, SCANNERS, tmpDataDir } from './config.mjs';

if (process.argv[2] !== 'init') {
  const args = process.argv;
  let dataDir: string | undefined;
  let tmp = false;
  for (let i = 2; i < args.length; i++) {
    if (args[i] === '--tmp') {
      tmp = true;
      args.splice(i--, 1);
      continue;
    }
    const m = /^--data-dir(?:=(.*))?$/.exec(args[i]);
    if (!m) continue;
    const value = m[1] ?? args[i + 1];
    if (!value || (m[1] === undefined && value.startsWith('-'))) {
      console.error('--data-dir needs a folder: --data-dir <folder>');
      process.exit(2);
    }
    dataDir = resolve(value); // from where scanboard started, before any chdir
    args.splice(i, m[1] === undefined ? 2 : 1);
    i--;
  }
  if (tmp && dataDir) {
    console.error('--tmp is a --data-dir (in the temporary folder): give one of them');
    process.exit(2);
  }
  if (tmp) dataDir = tmpDataDir(findRoot());
  if (dataDir) process.env[DATA_DIR_ENV] = dataDir;
}

const [command, ...rest] = process.argv.slice(2);

// anywhere on the line, as -h: `scanboard audit -v`, `scanboard doctor --version` (no command uses -v otherwise)
if (process.argv.slice(2).some((a) => a === '--version' || a === '-v')) {
  console.log(SCANBOARD_VERSION);
} else if (command === 'tool') {
  const [name, ...args] = rest;
  if (!SCANNERS.includes(name as (typeof SCANNERS)[number])) {
    console.error(`Usage: scanboard tool <${SCANNERS.join('|')}> [options]   (--help after the name for its options)`);
    process.exit(2);
  }
  // its own process: the scanners parse their own options and call process.exit
  const r = spawnSync(process.execPath, [...scannerArgs(name), ...args], { cwd: findRoot(), stdio: 'inherit' });
  process.exit(r.status ?? 1);
} else if (command === 'init') {
  await import('./init.mjs');
} else if (command === 'doctor') {
  await import('./doctor.mjs');
} else if (command === 'assessment') {
  process.chdir(findRoot());
  await import('./assessment-run.mjs');
} else if (command === 'sbom') {
  process.chdir(findRoot());
  await import('./sbom-run.mjs');
} else if (command === 'notify') {
  process.chdir(findRoot());
  await import('./notify-run.mjs');
} else {
  // the checks and the report: run.mts reads its options from process.argv itself
  process.chdir(findRoot());
  await import('./run.mjs');
}
