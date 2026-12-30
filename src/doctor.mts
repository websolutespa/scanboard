/**
 * `scanboard doctor`: what each check needs, on this machine and in this project, with what to do about anything
 * missing. Changes nothing. Exit code: 0 everything ready · 1 something missing (the checks that need it are skipped).
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { crowdedAdvice, crowdedInstall, locateCodeql, CODEQL_NOT_FOUND } from './codeql-cli.mjs';
import { codeqlLanguages } from './codeql-languages.mjs';
import {
  ALL_CHECKS,
  CONFIG_FILE,
  detectProjects,
  findRoot,
  loadProject,
  projectDir,
  repositoryFiles,
  SCANBOARD_VERSION,
  scannedImages,
  schemaAdvice,
  schemaUrl,
  semgrepToken,
  envSecret,
  type Project,
  type ProjectSpec,
} from './config.mjs';
import { installedScanner } from './sonar-scanner.mjs';
import {
  SERVER,
  serverState,
  SONAR_SCANNER_DOTNET_VERSION,
  SONAR_SCANNER_IMAGE,
  SONARQUBE_IMAGE,
  SONARQUBE_VERSION,
} from './sonarqube-server.mjs';
import { TRIVY_CACHE_VOLUME, TRIVY_IMAGE, TRIVY_VERSION } from './trivy.mjs';
import { API_KEY_ENV, serverVersion } from './dependency-track.mjs';

type Check = (typeof ALL_CHECKS)[number];

// note: worth reading, but nothing is missing (not counted, doesn't change the exit code)
type Level = 'ok' | 'note' | 'warn' | 'fail';
const lines: { level: Level; what: string; detail: string }[] = [];
const add = (level: Level, what: string, detail: string) => lines.push({ level, what, detail });
// first: the version these lines are about, when doctor's output is passed on
add('ok', 'scanboard', SCANBOARD_VERSION);
const run = (cmd: string, args: string[], cwd?: string) => {
  const r = spawnSync(cmd, args, {
    encoding: 'utf8',
    cwd,
    // corepack may fetch the yarn a project's packageManager names: nothing would answer its prompt
    env: { ...process.env, COREPACK_ENABLE_DOWNLOAD_PROMPT: '0' },
    shell: process.platform === 'win32' && ['pnpm', 'npm', 'yarn', 'bun', 'composer'].includes(cmd),
  });
  return { ok: r.status === 0, out: (r.stdout ?? '').trim(), err: (r.stderr ?? r.error?.message ?? '').trim() };
};
const firstLine = (s: string) => s.split(/\r?\n/)[0];

// ---------- the project
const root = findRoot();
let project: Project | undefined;
try {
  project = loadProject(root);
  add(
    'ok',
    'config',
    existsSync(join(root, CONFIG_FILE)) ? `${CONFIG_FILE} valid` : `no ${CONFIG_FILE}: defaults (scanboard init creates one)`,
  );
} catch (e) {
  add('fail', 'config', (e as Error).message);
}
if (project) {
  const data = project.dataInProject;
  if (!data) add('ok', 'data folder', `${project.dirs.data}, outside the project (--data-dir or --tmp): nothing to git-ignore`);
  else {
    const ignored = spawnSync('git', ['check-ignore', '-q', `${data}/probe`], { cwd: root }).status === 0;
    add(
      ignored ? 'ok' : 'fail',
      'data folder',
      ignored
        ? `${data}/ is git-ignored`
        : `${data}/ is not git-ignored: add /${data}/ to .gitignore (scanboard init does), or put it outside with --tmp or --data-dir <folder>`,
    );
  }

  // the projects: from the config, or detected; a configured list that no longer matches the repository is a warning
  const name = (p: ProjectSpec) => `${p.type} ${p.path}`;
  const list = project.projects.length ? project.projects.map(name).join(', ') : 'none';
  if (project.projectsFrom === 'detected') add('ok', 'projects', `${list} (detected: "projects" in ${CONFIG_FILE} fixes the list)`);
  else {
    const detected = detectProjects(repositoryFiles(root)).map(name);
    const configured = project.projects.map(name);
    const added = detected.filter((p) => !configured.includes(p));
    const gone = configured.filter((p) => !detected.includes(p));
    const drift = [added.length ? `not in the config: ${added.join(', ')}` : '', gone.length ? `no longer found: ${gone.join(', ')}` : '']
      .filter(Boolean)
      .join('; ');
    add(drift ? 'warn' : 'ok', 'projects', drift ? `${list}; ${drift} (update "projects" in ${CONFIG_FILE})` : list);
  }

  // the file's $schema: the installed package's once scanboard is a dev dependency, so updates bring their schema.
  // A note, not a warning: the editor's completion is stale, no check is missing. No file (the defaults): nothing to say
  // (the project loaded, so a file there is valid JSON).
  if (existsSync(join(root, CONFIG_FILE))) {
    const current = (JSON.parse(readFileSync(join(root, CONFIG_FILE), 'utf8')) as { $schema?: unknown }).$schema;
    const advice = schemaAdvice(current, schemaUrl(root));
    if (advice) add('note', 'schema', `${CONFIG_FILE}: ${advice}`);
  }
}

// ---------- tools: a missing one is a warning only when a configured check needs it
const checks: readonly Check[] = project?.config.checks ?? ALL_CHECKS;
const uses = (c: Check) => checks.includes(c);
const major = Number(process.versions.node.split('.')[0]);
add(major >= 22 ? 'ok' : 'fail', 'node', `${process.versions.node}${major >= 22 ? '' : ': scanboard needs 22 or later'}`);
const git = run('git', ['--version']);
add(git.ok ? 'ok' : 'fail', 'git', git.ok ? git.out : 'not found: every check needs it');
// the node projects' lockfiles decide who audits them: pnpm, npm, yarn or bun
const lockfileOf = (p: ProjectSpec) =>
  ['pnpm-lock.yaml', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'bun.lock', 'bun.lockb'].find((f) =>
    existsSync(join(root, projectDir(p), f)),
  );
const nodeLocks = (project?.projects ?? []).filter((p) => p.type === 'node').map((p) => ({ p, lock: lockfileOf(p) }));
const auditsWith = (tool: 'pnpm' | 'npm') =>
  // no config to read: assume a pnpm project, as before npm support
  uses('audit') &&
  (!project ||
    nodeLocks.some(({ lock }) => (tool === 'pnpm' ? lock === 'pnpm-lock.yaml' : /^(package-lock|npm-shrinkwrap)\.json$/.test(lock ?? ''))));
const pnpm = run('pnpm', ['--version']);
if (pnpm.ok) add('ok', 'pnpm', pnpm.out);
else if (auditsWith('pnpm')) add('fail', 'pnpm', 'not found: the audit check needs it for the pnpm projects (npm i -g pnpm)');
else add('ok', 'pnpm', 'not found: not needed, no pnpm project to audit');
if (project && auditsWith('npm')) {
  const npm = run('npm', ['--version']);
  const npmMajor = Number(npm.out.split('.')[0]);
  if (!npm.ok) add('fail', 'npm', 'not found: the audit check needs it for the npm projects (it comes with Node)');
  else if (npmMajor < 7) add('fail', 'npm', `${npm.out}: the audit check needs npm 7 or later (npm i -g npm)`);
  else add('ok', 'npm', npm.out);
}
// yarn: the version each project uses (corepack and its packageManager field, or a yarnPath)
if (uses('audit'))
  for (const { p } of nodeLocks.filter(({ lock }) => lock === 'yarn.lock')) {
    const yarn = run('yarn', ['--version'], join(root, projectDir(p)));
    let berryLock = false;
    try {
      berryLock = /^__metadata:/m.test(readFileSync(join(root, projectDir(p), 'yarn.lock'), 'utf8'));
    } catch {
      // unreadable: the audit says so
    }
    if (!yarn.ok) add('fail', 'yarn', `node ${p.path}: not found, so its dependencies aren't audited (corepack enable, or npm i -g yarn)`);
    else if (yarn.out.startsWith('1.') && berryLock)
      add('fail', 'yarn', `node ${p.path}: yarn.lock is for yarn 2 or later, but yarn ${yarn.out} runs there: corepack enable`);
    else add('ok', 'yarn', `${yarn.out}${nodeLocks.length > 1 ? ` (node ${p.path})` : ''}`);
  }
// bun: 1.2.15 or later has bun audit
if (uses('audit') && nodeLocks.some(({ lock }) => /^bun\.lockb?$/.test(lock ?? ''))) {
  const bun = run('bun', ['--version']);
  const [maj, min, patch] = bun.out.split('.').map(Number);
  if (!bun.ok) add('fail', 'bun', "not found: the bun projects aren't audited until then (https://bun.sh)");
  else if (maj < 1 || (maj === 1 && (min < 2 || (min === 2 && patch < 15))))
    add('fail', 'bun', `${bun.out}: the audit check needs bun 1.2.15 or later (bun upgrade)`);
  else add('ok', 'bun', bun.out);
}
if (uses('audit'))
  for (const { p, lock } of nodeLocks)
    if (!lock)
      add('warn', 'lockfile', `node ${p.path}: none, so its dependencies aren't audited (pnpm, npm, yarn or bun install writes one)`);
    else if (lock === 'bun.lockb')
      add(
        'note',
        'lockfile',
        `node ${p.path}: bun.lockb, so the findings go without installed versions (bun install --save-text-lockfile writes bun.lock)`,
      );

// uv and pip-audit audit the python projects (a Pipfile.lock needs only pip-audit)
if (project?.projects.some((p) => p.type === 'python') && uses('audit')) {
  for (const [tool, args, install] of [
    ['uv', ['--version'], 'https://docs.astral.sh/uv/ (e.g. pipx install uv)'],
    ['pip-audit', ['--version'], 'e.g. pipx install pip-audit, or uv tool install pip-audit'],
  ] as const) {
    const r = run(tool, [...args]);
    add(r.ok ? 'ok' : 'warn', tool, r.ok ? firstLine(r.out) : `not found: the python projects aren't audited until then (${install})`);
  }
}

// the .NET SDK restores and lists the dotnet projects' packages (CodeQL's C# extraction uses it too), and builds them
// for SonarQube's C# analysis
const hasDotnet = !!project?.projects.some((p) => p.type === 'dotnet');
if (hasDotnet && (uses('audit') || uses('codeql') || uses('sonarqube'))) {
  const sdk = run('dotnet', ['--version']);
  const major = Number(sdk.out.split('.')[0]);
  const without = [
    uses('audit') ? "the dotnet projects aren't audited" : '',
    uses('sonarqube') ? "SonarQube doesn't analyze their C#" : '',
  ].filter(Boolean);
  if (!sdk.ok)
    add(
      'warn',
      'dotnet',
      `not found: ${without.length ? `${without.join(', and ')} until then` : 'CodeQL may not resolve their dependencies'} (https://dotnet.microsoft.com/download)`,
    );
  else if (major < 8) add('warn', 'dotnet', `SDK ${sdk.out}: scanboard needs 8 or later (dotnet list package --format json)`);
  else add('ok', 'dotnet', `SDK ${sdk.out}`);
}

// eol: endoflife.date's catalogue, which the check downloads whole and caches; a config listing "checks" from before it
if (project && uses('eol')) {
  let fetchedAt: number | undefined;
  try {
    fetchedAt = (JSON.parse(readFileSync(join(project.dirs.security, 'eol-catalogue.json'), 'utf8')) as { fetchedAt?: number }).fetchedAt;
  } catch {
    // not downloaded yet
  }
  add(
    'ok',
    'eol',
    fetchedAt
      ? `endoflife.date catalogue of ${new Date(fetchedAt).toISOString().slice(0, 10)} (downloaded again after 7 days)`
      : 'endoflife.date catalogue: downloaded at the first run (about 3 MB; nothing about the project is sent)',
  );
} else if (project)
  add('note', 'eol', `not in "checks" in ${CONFIG_FILE}: add "eol" to check runtimes, frameworks and base images for their end of life`);

// audit's front-end libraries: retire.js's signatures, downloaded whole and cached
if (project && uses('audit')) {
  let fetchedAt: number | undefined;
  try {
    fetchedAt = (JSON.parse(readFileSync(join(project.dirs.security, 'libraries-signatures.json'), 'utf8')) as { fetchedAt?: number })
      .fetchedAt;
  } catch {
    // not downloaded yet
  }
  add(
    'ok',
    'libraries',
    fetchedAt
      ? `retire.js signatures of ${new Date(fetchedAt).toISOString().slice(0, 10)} (downloaded again after a day)`
      : 'retire.js signatures: downloaded at the first audit with scripts or pages to read (about 650 KB; nothing about the project is sent)',
  );
}

// Composer audits the php projects, from composer.lock (it runs on PHP, which it needs too)
const phpProjects = (project?.projects ?? []).filter((p) => p.type === 'php');
if (phpProjects.length && uses('audit')) {
  const composer = run('composer', ['--version', '--no-ansi']);
  const v = composer.out
    .split(/\s+/)
    .map((t) => /^(\d+)\.(\d+)\.\d+/.exec(t))
    .find(Boolean);
  if (!composer.ok || !v)
    add('warn', 'composer', "not found: the php projects aren't audited until then (https://getcomposer.org/download/, with PHP)");
  else if (Number(v[1]) < 2 || (Number(v[1]) === 2 && Number(v[2]) < 6))
    add('warn', 'composer', `${v[0]}: scanboard needs 2.6 or later (composer audit --locked; composer self-update)`);
  else add('ok', 'composer', `Composer ${v[0]}`);
  for (const p of phpProjects)
    if (!existsSync(join(root, projectDir(p), 'composer.lock')))
      add('warn', 'lockfile', `php ${p.path}: no composer.lock, so its dependencies aren't audited (composer update writes one)`);
}
if (phpProjects.length && uses('codeql'))
  add('note', 'codeql', 'CodeQL has no PHP analysis: the php projects are covered by Semgrep (p/php)');

// WordPress outside Composer: listed, its core's release checked by eol; its plugins and themes by nothing yet
for (const p of (project?.projects ?? []).filter((x) => x.type === 'wordpress'))
  if (uses('audit') || uses('eol'))
    add(
      'note',
      'wordpress',
      `wordpress ${p.path}: core's release is checked by eol; its plugins' and themes' vulnerabilities aren't checked yet (no WordPress vulnerability feed), so audit reports them as not checked`,
    );

// the images: the image check reads them (Scout and Trivy), and the secret scan too when the project builds one
const images = (project?.images ?? []).map((image) => {
  const dockerfile = (image.dockerfile ?? join(image.context, 'Dockerfile')).replace(/\\/g, '/');
  return { name: image.name, dockerfile, hasDockerfile: existsSync(join(root, dockerfile)) };
});
const hasDockerfile = images.some((i) => i.hasDockerfile);
const imageUsers: Check[] = uses('image') ? ['image'] : [];
if (uses('secrets') && hasDockerfile) imageUsers.push('secrets');
const imageScanners = project?.config.imageScanners ?? ['scout', 'trivy'];

const docker = run('docker', ['version', '--format', '{{.Server.Version}}']);
const dockerUsers = [...new Set<Check>([...imageUsers, ...(['iac', 'semgrep', 'sonarqube'] as const).filter((c) => uses(c))])];
if (docker.ok) add('ok', 'docker', `engine ${docker.out}`);
else if (dockerUsers.length) add('warn', 'docker', `not running or not installed: ${dockerUsers.join(', ')} skipped until then`);
else add('ok', 'docker', 'not running or not installed: not needed by the configured checks');

if (docker.ok && uses('image') && imageScanners.includes('scout')) {
  const scout = run('docker', ['scout', 'version']);
  const alone = imageScanners.length === 1;
  const install =
    'it comes with Docker Desktop; without it: https://github.com/websolutespa/scanboard/blob/main/docs/install-docker-scout.md';
  if (scout.ok) add('ok', 'docker scout', firstLine(scout.out.replace(/^.*?version:?\s*/is, 'version ')));
  else if (alone) add('warn', 'docker scout', `plugin missing: the image check is skipped (${install}; or "trivy" in "imageScanners")`);
  else
    add(
      'note',
      'docker scout',
      `plugin missing: the image check runs Trivy alone, a partial result (${install}; "imageScanners": ["trivy"] leaves it out on purpose)`,
    );
}
if (docker.ok && uses('image') && imageScanners.includes('trivy')) {
  // its database: downloaded at the first run into a volume every repository shares, refreshed when a day old
  const cache = run('docker', ['volume', 'inspect', TRIVY_CACHE_VOLUME, '--format', '{{.CreatedAt}}']);
  add(
    'ok',
    'trivy',
    `${TRIVY_VERSION}, its image pinned by digest; ${
      cache.ok
        ? `database in the Docker volume ${TRIVY_CACHE_VOLUME}`
        : `database downloaded at the first run (about 150 MB, nearly 2 GB unpacked, into the Docker volume ${TRIVY_CACHE_VOLUME}; nothing about the image is sent)`
    }`,
  );
}
if (docker.ok && uses('iac')) {
  // its checks are built into the image: nothing else to download, and the container has no network
  const image = run('docker', ['image', 'inspect', TRIVY_IMAGE, '--format', '{{.Id}}']).ok;
  add(
    'ok',
    'iac',
    `Trivy ${TRIVY_VERSION}, its image pinned by digest${image ? '' : ' (pulled at the first run, about 260 MB)'}; its built-in checks, run without network`,
  );
} else if (project && !uses('iac'))
  // a config listing "checks" from before it
  add(
    'note',
    'iac',
    `not in "checks" in ${CONFIG_FILE}: add "iac" to check Dockerfiles, Kubernetes manifests, Terraform and the like for misconfigurations`,
  );
if (docker.ok && uses('sonarqube')) {
  // the server and the scanner peak at about 4 GiB together, next to Semgrep and the image checks
  const bytes = Number(run('docker', ['info', '--format', '{{.MemTotal}}']).out);
  const gb = bytes / 1024 ** 3;
  if (bytes > 0) {
    const raise = 'Docker Desktop: Settings › Resources; WSL 2: memory= in .wslconfig';
    add(
      gb < 4 ? 'warn' : gb < 6 ? 'note' : 'ok',
      'docker memory',
      gb < 4
        ? `${gb.toFixed(1)} GB: too little for SonarQube's server and scanner (about 4 GiB at peak), give Docker 6 GB or more (${raise})`
        : gb < 6
          ? `${gb.toFixed(1)} GB: enough for SonarQube, tight next to the other checks in parallel; 6 GB or more is better (${raise})`
          : `${gb.toFixed(1)} GB`,
    );
  }
  const missing = [
    [SONARQUBE_IMAGE, 'the server, 2.4 GB'],
    [SONAR_SCANNER_IMAGE, "the scanner's Node.js, 0.3 GB"],
  ]
    .filter(([image]) => !run('docker', ['image', 'inspect', image, '--format', '{{.Id}}']).ok)
    .map(([, what]) => what);
  // the scanner itself, in the project's data folder
  const { dirs } = project ?? {};
  if (!dirs || !(['amd64', 'arm64'] as const).some((arch) => installedScanner(dirs.sonarqube, arch).installed))
    missing.push('the scanner, 60 MB');
  const server = serverState();
  const state = !server.exists
    ? 'its server is created at the first scan (about 30 s more)'
    : server.image !== SONARQUBE_IMAGE
      ? `the ${SERVER} container comes from another SonarQube: the next scan recreates it, with its data`
      : server.running
        ? `${SERVER} running, holding about 2 GiB (keepServer, or a scan now; scanboard tool sonarqube --stop stops it)`
        : `${SERVER} stopped: each scan starts it, and stops it after`;
  add(
    'ok',
    'sonarqube',
    `${SONARQUBE_VERSION}, its images pinned by digest; ${state}${missing.length ? `; downloaded at the first scan: ${missing.join(', ')}` : ''}`,
  );
  if (hasDotnet)
    add(
      'note',
      'sonarqube c#',
      `the dotnet projects are built for it, from a copy in the data folder, by SonarScanner for .NET ${SONAR_SCANNER_DOTNET_VERSION} (installed there at the first scan, from nuget.org): their build runs as dotnet build does`,
    );
}
if (project) {
  const scanned = docker.ok ? scannedImages(project) : images.map((i) => i.name);
  const many = images.length > 1;
  for (const [i, { name, dockerfile, hasDockerfile: buildable }] of images.entries()) {
    const image = docker.ok ? run('docker', ['image', 'inspect', scanned[i], '--format', '{{.Created}}']) : undefined;
    if (image?.ok)
      add(
        'ok',
        'image',
        `${scanned[i]} built ${new Date(image.out).toLocaleString('en-GB')}${
          scanned[i] === name ? '' : ` (no ${name}; the next scanboard --build tags that one)`
        }`,
      );
    else if (!imageUsers.length) add('ok', 'image', `${many ? `${name}: ` : ''}not used: no ${dockerfile}, and image isn't in "checks"`);
    else if (!buildable)
      add(
        'warn',
        'image',
        many
          ? `${name}: there's no ${dockerfile} to build it: set its context or dockerfile in "image"`
          : `${imageUsers.join(' and ')} ${imageUsers.length > 1 ? 'are' : 'is'} in "checks" but there's no ${dockerfile} to build ${name}: set image.context or image.dockerfile, or take image out of "checks"`,
      );
    else if (docker.ok) add('warn', 'image', `${name} not built yet: scanboard --build builds it`);
  }
}

const gitleaks = run('gitleaks', ['version']);
if (gitleaks.ok) add('ok', 'gitleaks', gitleaks.out);
else if (uses('secrets'))
  add('warn', 'gitleaks', 'not found: the secrets check is skipped (https://github.com/gitleaks/gitleaks#installing)');
else add('ok', 'gitleaks', `not found: not needed, secrets isn't in "checks"`);

// the Semgrep token: only whether it's there, never its value
const tokenSource = semgrepToken(root)?.source;
add('ok', 'semgrep token', tokenSource ? `set (in ${tokenSource})` : 'not set: optional, Semgrep runs without signing in');

// Dependency-Track, when configured: the server answers (its version needs no key), the key is there (never its value)
const policy = project?.config.licences;
if (policy) {
  const accepted = Object.keys(policy.packages).length;
  add(
    uses('audit') ? 'ok' : 'warn',
    'licences',
    `deny ${policy.deny.join(', ')}${accepted ? `, ${accepted} package(s) accepted` : ''}: ${uses('audit') ? "audit reads each production dependency's licence (the lockfile's, the installed package's, else npm's or PyPI's)" : 'audit is not in "checks", so no licence is read'}`,
  );
}
const dt = project?.config.dependencyTrack;
if (dt) {
  const server = await serverVersion(dt.url);
  const keyFrom = envSecret(root, API_KEY_ENV)?.source;
  const plain = /^http:/i.test(dt.url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(dt.url);
  if (typeof server === 'string') add('warn', 'dependency-track', `${dt.url}: ${server}; sbom --upload can't send until then`);
  else if (!keyFrom)
    add(
      'warn',
      'dependency-track',
      `${server.version} at ${dt.url}; ${API_KEY_ENV} not set (environment, .env.local or .env): sbom --upload needs it`,
    );
  else if (plain)
    add(
      'warn',
      'dependency-track',
      `${server.version} at ${dt.url}, key set (in ${keyFrom}); plain http: the key and the SBOMs cross the network unencrypted`,
    );
  else add('ok', 'dependency-track', `${server.version} at ${dt.url}, key set (in ${keyFrom}): scanboard sbom --upload sends the SBOMs`);
}

const cli = locateCodeql();
const codeqlLanguagesHere = codeqlLanguages(project?.projects ?? [], project?.workflows);
if (!cli && uses('codeql') && codeqlLanguagesHere.length)
  add('warn', 'codeql', `${CODEQL_NOT_FOUND} Until then the codeql check is skipped.`);
else if (!cli)
  add(
    'ok',
    'codeql',
    `not found: not needed, ${uses('codeql') ? 'no project in a language it analyzes here' : `codeql isn't in "checks"`}`,
  );
else {
  const v = run(cli, ['version', '--format=terse']);
  const crowded = crowdedInstall(cli);
  add(
    crowded ? 'warn' : v.ok ? 'ok' : 'fail',
    'codeql',
    crowded ? crowdedAdvice(crowded) : v.ok ? `${v.out} (${cli})` : `${cli} doesn't start: ${firstLine(v.err)}`,
  );
}
// CodeQL's terms, whenever the check would run here: scanboard can't tell whether this code may be analyzed
if (uses('codeql') && codeqlLanguagesHere.length)
  add(
    'note',
    'codeql licence',
    `free only for code under an OSI-approved licence; client, company or private code needs GitHub Code Security, else take codeql out of "checks" (codeql --license)`,
  );

// ---------- report
const icon: Record<Level, string> = { ok: '✔', note: 'ℹ', warn: '⚠', fail: '✖' };
const width = Math.max(...lines.map((l) => l.what.length));
for (const l of lines) console.log(`${icon[l.level]} ${l.what.padEnd(width)}  ${l.detail}`);
const missing = lines.filter((l) => l.level === 'warn' || l.level === 'fail').length;
console.log(
  missing
    ? `\n${missing} thing(s) to look at: the checks that need them are skipped until then.`
    : '\nReady: scanboard runs every configured check.',
);
process.exit(missing ? 1 : 0);
