/**
 * `scanboard init [--skill] [--plugin]`: sets up the repository scanboard is run in. Only ever adds: an existing file
 * is extended or left alone, never overwritten (except the skill copy, which scanboard owns).
 *
 *   scanboard.json               settings: the data folder (git-ignored: added to .gitignore), the projects detected;
 *                                "suppressions", the accepted findings with their reasons (an empty list to start)
 *   package.json                 "security": "scanboard", when scanboard is installed in the project
 *
 * Installed in the project (a dev dependency), scanboard runs as `pnpm security` (`npx scanboard` in an npm project)
 * and its schema is read from node_modules; otherwise (a repository without Node, or run through npx) the VS Code entries use
 * `npx -y @websolutespa/scanboard@<this version>` and the schema a URL pinned to this version.
 *   .env.example                 the optional SEMGREP_APP_TOKEN
 *   .vscode/launch.json          Run and Debug entries: created if missing, else printed to paste (it holds comments)
 *   --skill                      copies the scanboard-fix skill to .claude/skills/
 *   --plugin                     declares the scanboard plugin in .claude/settings.json instead (updates with it)
 *   --schedule                   .github/workflows/scanboard-schedule.yml: eol and audit every few days, what's new
 *                                told (src/schedule.mts); an existing one is left as it is
 */
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, posix } from 'node:path';
import { parseArgs } from 'node:util';
import { codeqlLanguages } from './codeql-languages.mjs';
import { DEFAULT_EVERY_DAYS, SCHEDULE_FILE, scheduleWorkflow, type ScheduleTool } from './schedule.mjs';
import {
  CONFIG_FILE,
  DEFAULTS,
  detectProjects,
  findRoot,
  installedIn,
  loadProject,
  repositoryFiles,
  SCANBOARD_VERSION,
  schemaUrl,
  hasWorkflows,
  projectDir,
} from './config.mjs';

const USAGE = `Usage: scanboard init [--skill | --plugin] [--schedule] [--data-dir <folder>]

  --skill              copy the scanboard-fix skill (Claude Code) to .claude/skills/scanboard-fix/
  --plugin             declare the scanboard plugin in .claude/settings.json instead: the skill then updates with it
  --schedule           a GitHub Actions workflow: eol and audit every ${DEFAULT_EVERY_DAYS} days (SCANBOARD_EVERY_DAYS), what's new
                       opening a GitHub issue and, with the SCANBOARD_WEBHOOK_URL secret, going to Teams or Slack
  --data-dir <folder>  where scanners write (default ${DEFAULTS.dataDir}; git-ignored)
  -h, --help`;

let opts: { skill?: boolean; plugin?: boolean; schedule?: boolean; 'data-dir'?: string; help?: boolean };
try {
  opts = parseArgs({
    args: process.argv.slice(3),
    options: {
      skill: { type: 'boolean' },
      plugin: { type: 'boolean' },
      schedule: { type: 'boolean' },
      'data-dir': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  }).values;
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (opts.help) {
  console.log(USAGE);
  process.exit(0);
}
if (opts.skill && opts.plugin) {
  console.error('--skill and --plugin are two ways to get the same skill: choose one.');
  process.exit(2);
}

const root = findRoot();
const done: string[] = [];
const todo: string[] = [];
const read = (f: string) => (existsSync(join(root, f)) ? readFileSync(join(root, f), 'utf8') : undefined);
/** A JSON file's own indentation, so an edit doesn't reformat it. */
const indentOf = (text: string) => /^\{\r?\n([ \t]+)"/.exec(text)?.[1] ?? '  ';
const eol = (text: string) => (text.includes('\r\n') ? '\r\n' : '\n');

const version = SCANBOARD_VERSION;
/** scanboard installed in this project (a dev dependency): run as `pnpm security`, the schema from node_modules */
const installedHere = installedIn(root);
const hasPackageJson = existsSync(join(root, 'package.json'));
/** the package manager of the root's lockfile (pnpm without one): its commands in what init writes and prints */
const manager =
  (
    [
      ['pnpm', 'pnpm-lock.yaml'],
      ['npm', 'package-lock.json'],
      ['npm', 'npm-shrinkwrap.json'],
      ['yarn', 'yarn.lock'],
      ['bun', 'bun.lock'],
      ['bun', 'bun.lockb'],
    ] as const
  ).find(([, lock]) => existsSync(join(root, lock)))?.[0] ?? 'pnpm';
const MANAGERS = {
  // npm: npx runs the installed one (`npm run security --build` would take --build as npm's own setting)
  npm: { run: 'npx scanboard', add: 'npm i -D', script: 'npm run security, npm run security codeql' },
  pnpm: { run: 'pnpm security', add: 'pnpm add -D', script: 'pnpm security, pnpm security codeql' },
  yarn: { run: 'yarn security', add: 'yarn add -D', script: 'yarn security, yarn security codeql' },
  bun: { run: 'bun run security', add: 'bun add -d', script: 'bun run security, bun run security codeql' },
};
const MANAGER = MANAGERS[manager];
/** how scanboard runs here, for the VS Code entries and the next steps */
const runCommand = installedHere && hasPackageJson ? MANAGER.run : `npx -y @websolutespa/scanboard@${version}`;

// ---------- scanboard.json: an existing one is left as it is ("suppressions" is optional there)
if (!read(CONFIG_FILE)) {
  const dataDir = opts['data-dir'] ?? DEFAULTS.dataDir;
  // written once, so runs are predictable and the list can be edited; doctor warns when the repository changes
  const projects = detectProjects(repositoryFiles(root));
  // no Dockerfile: no image to scan, so the image check starts out of "checks" (added back once the project has one)
  const noImage = !existsSync(join(root, 'Dockerfile'));
  // only projects CodeQL has no language for (php), and no workflows for it to read: codeql starts out of "checks" too
  const noCodeql = projects.length > 0 && !codeqlLanguages(projects, hasWorkflows(root)).length;
  const left = [...(noImage ? ['image'] : []), ...(noCodeql ? ['codeql'] : [])];
  const checks: string[] = DEFAULTS.checks.filter((c) => !left.includes(c));
  const config = {
    $schema: schemaUrl(root),
    dataDir,
    ...(projects.length ? { projects } : {}),
    ...(left.length ? { checks } : {}),
    // last: the part that grows
    suppressions: [],
  };
  writeFileSync(join(root, CONFIG_FILE), `${JSON.stringify(config, null, 2)}\n`);
  const found = projects.length ? `projects ${projects.map((p) => `${p.type} ${p.path}`).join(', ')}` : 'no project detected';
  done.push(
    `${CONFIG_FILE}: created (dataDir ${dataDir}; ${found}${noImage ? '; no Dockerfile, so image is left out of "checks": add it when there is one' : ''}${noCodeql ? '; CodeQL has no PHP, so codeql is left out of "checks" (Semgrep covers PHP)' : ''}; an accepted finding goes in "suppressions", with its reason; every other setting has a default, see the README)`,
  );
}
let project;
try {
  project = loadProject(root);
} catch (e) {
  console.error((e as Error).message);
  process.exit(2);
}
const { dataDir } = project.config;

// ---------- .gitignore: the data folder holds databases, reports and copies of matched code
const ignored = spawnSync('git', ['check-ignore', '-q', `${dataDir}/probe`], { cwd: root }).status === 0;
if (!ignored) {
  const gi = read('.gitignore') ?? '';
  const nl = eol(gi || '\n');
  writeFileSync(
    join(root, '.gitignore'),
    `${gi}${gi && !gi.endsWith('\n') ? nl : ''}${nl}# scanboard: scanner output (databases, reports)${nl}/${dataDir}/${nl}`,
  );
  done.push(`.gitignore: /${dataDir}/ added`);
}

// ---------- package.json script: only when the script can find scanboard (installed in the project)
const pkgText = read('package.json');
if (pkgText && !installedHere)
  todo.push(`To run scanboard as ${MANAGER.run}: ${MANAGER.add} @websolutespa/scanboard, then scanboard init again (adds the script)`);
if (pkgText && installedHere) {
  const pkg = JSON.parse(pkgText) as { scripts?: Record<string, string> };
  if (!pkg.scripts?.security) {
    pkg.scripts = { ...pkg.scripts, security: 'scanboard' };
    writeFileSync(
      join(root, 'package.json'),
      `${JSON.stringify(pkg, null, indentOf(pkgText)).replace(/\n/g, eol(pkgText))}${eol(pkgText)}`,
    );
    done.push(`package.json: "security": "scanboard" (${MANAGER.script}, …)`);
  } else if (!pkg.scripts.security.includes('scanboard'))
    todo.push(`package.json already has a "security" script (${pkg.scripts.security}): point it to scanboard if you want`);
}

// ---------- .env.example
const envExample = read('.env.example');
if (envExample !== undefined && !envExample.includes('SEMGREP_APP_TOKEN')) {
  const nl = eol(envExample || '\n');
  writeFileSync(
    join(root, '.env.example'),
    `${envExample}${envExample && !envExample.endsWith('\n') ? nl : ''}${nl}# optional: Semgrep token for scanboard (semgrep.dev > Settings > Tokens): also runs the rules your account can${nl}# use. Read from .env.local or .env; never needed in an image.${nl}# SEMGREP_APP_TOKEN=${nl}`,
  );
  done.push('.env.example: optional SEMGREP_APP_TOKEN documented');
}

// ---------- VS Code Run and Debug entries
const entry = (name: string, command: string, order: number, comment: string) =>
  [
    `    {`,
    `      // ${comment}`,
    `      "name": "${name}",`,
    `      "type": "node-terminal",`,
    `      "request": "launch",`,
    `      "command": "${command}",`,
    `      "cwd": "\${workspaceFolder}",`,
    `      "presentation": { "group": "security", "order": ${order} }`,
    `    }`,
  ].join('\n');
const entries = [
  entry(
    'security:all',
    `${runCommand} --build`,
    1,
    'every check in parallel, after rebuilding the image: one report of every open finding',
  ),
  entry(
    'security:audit',
    `${runCommand} audit`,
    2,
    "known vulnerabilities in each project's dependencies, and in the front-end libraries no lockfile lists",
  ),
  entry('security:image', `${runCommand} image`, 3, 'Docker Scout and Trivy: CVEs in the image as built (security:all rebuilds it)'),
  entry('security:secrets', `${runCommand} secrets`, 4, 'gitleaks: git history, working tree and image, including own .env values'),
  entry('security:semgrep', `${runCommand} semgrep`, 5, 'Semgrep registry rulesets on the sources, in Docker'),
  entry('security:codeql', `${runCommand} codeql`, 6, 'CodeQL security-extended and code-quality queries on the sources'),
  entry('security:sonarqube', `${runCommand} sonarqube`, 7, 'SonarQube: code quality and security issues, with a local server in Docker'),
  entry('security:iac', `${runCommand} iac`, 8, 'Trivy: misconfigurations in Dockerfiles, Kubernetes, Helm, Terraform…, in Docker'),
].join(',\n');
const launch = read('.vscode/launch.json');
if (launch === undefined) {
  mkdirSync(join(root, '.vscode'), { recursive: true });
  writeFileSync(
    join(root, '.vscode/launch.json'),
    `{\n  // scanboard: every entry updates the one report (${dataDir}/security/report.md)\n  "version": "0.2.0",\n  "configurations": [\n${entries}\n  ]\n}\n`,
  );
  done.push('.vscode/launch.json: created with the security entries');
} else if (!Object.values(MANAGERS).some((m) => launch.includes(m.run)) && !launch.includes('@websolutespa/scanboard')) {
  todo.push(`.vscode/launch.json exists (and may hold comments): add these to "configurations" yourself:\n\n${entries}\n`);
}

// ---------- the scheduled workflow: the tools the projects' audits need, and only those
if (opts.schedule) {
  if (read(SCHEDULE_FILE) !== undefined)
    todo.push(`${SCHEDULE_FILE} exists: left as it is (delete it and run init --schedule again for this version's)`);
  else {
    const tools = new Set<ScheduleTool>();
    let globalJson: string | undefined;
    for (const p of project.projects) {
      const dir = projectDir(p);
      const has = (f: string) => existsSync(join(root, dir, f));
      if (p.type === 'node') {
        if (has('pnpm-lock.yaml') || has('yarn.lock')) tools.add('corepack');
        if (has('bun.lock') || has('bun.lockb')) tools.add('bun');
      } else if (p.type === 'python') tools.add('uv');
      else if (p.type === 'php') tools.add('php');
      else if (p.type === 'dotnet') {
        tools.add('dotnet');
        // the SDK dotnet would pick: the nearest global.json up from the project, the root's at most
        for (let d = dir; !globalJson; d = posix.dirname(d)) {
          if (existsSync(join(root, d, 'global.json'))) globalJson = posix.join(d, 'global.json');
          if (d === '.') break;
        }
      }
    }
    mkdirSync(dirname(join(root, SCHEDULE_FILE)), { recursive: true });
    writeFileSync(join(root, SCHEDULE_FILE), scheduleWorkflow({ version, tools, globalJson, repository: basename(root) }));
    done.push(
      `${SCHEDULE_FILE}: eol and audit every ${DEFAULT_EVERY_DAYS} days on GitHub Actions, what's new opening a GitHub issue (commit and push it to start)`,
    );
    todo.push(
      'Optional, in the repository on GitHub (Settings > Secrets and variables > Actions): the SCANBOARD_WEBHOOK_URL secret, a Teams workflow or Slack webhook; the SCANBOARD_EVERY_DAYS variable, for another interval',
    );
  }
}

// ---------- the skill
// the whole folder: SKILL.md and the references it reads when it needs them
const pluginSkill = join(import.meta.dirname, '..', 'plugins', 'scanboard', 'skills', 'scanboard-fix');
if (opts.skill) {
  cpSync(pluginSkill, join(root, '.claude', 'skills', 'scanboard-fix'), { recursive: true, force: true });
  done.push('.claude/skills/scanboard-fix/: the skill and its references, copied (re-run init --skill after updating scanboard)');
} else if (opts.plugin) {
  const settingsPath = join(root, '.claude', 'settings.json');
  const text = read('.claude/settings.json');
  let settings: Record<string, unknown> = {};
  try {
    settings = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    console.error('.claude/settings.json is not plain JSON: add the plugin by hand (see the README).');
    process.exit(2);
  }
  const markets = { ...(settings.extraKnownMarketplaces as object | undefined) } as Record<string, unknown>;
  const enabled = { ...(settings.enabledPlugins as object | undefined) } as Record<string, unknown>;
  if (!markets.scanboard || enabled['scanboard@scanboard'] !== true) {
    markets.scanboard ??= { source: { source: 'github', repo: 'websolutespa/scanboard' } };
    enabled['scanboard@scanboard'] = true;
    mkdirSync(dirname(settingsPath), { recursive: true });
    writeFileSync(settingsPath, `${JSON.stringify({ ...settings, extraKnownMarketplaces: markets, enabledPlugins: enabled }, null, 2)}\n`);
    done.push('.claude/settings.json: the scanboard plugin declared');
  }
  todo.push('Install the plugin once on each machine, if not yet: claude plugin install scanboard@scanboard --scope project');
} else todo.push('The scanboard-fix skill (Claude Code): scanboard init --plugin (updates with scanboard) or --skill (a copy)');

console.log(done.length ? `Done:\n${done.map((d) => `  ✔ ${d}`).join('\n')}` : 'Nothing to add: the project is set up.');
if (todo.length) console.log(`\nTo do:\n${todo.map((t) => `  • ${t}`).join('\n')}`);
const doctorCommand = runCommand === 'pnpm security' ? 'pnpm exec scanboard doctor' : `${runCommand} doctor`;
console.log(`\nNext: ${doctorCommand} (checks the tools on this machine), then ${runCommand}.`);
