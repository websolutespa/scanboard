/**
 * Local CodeQL scan of each language the repository's projects call for (codeql-languages.mts): JavaScript/TypeScript
 * for node projects; and of its GitHub Actions workflows, when it has some. Its security-extended queries, and with
 * codeql.quality (on by default) its code-quality ones too: their findings are maintainability and reliability, which
 * `scanboard` reports as quality findings.
 *
 *   scanboard tool codeql                      # build each database (only if its sources changed), analyze, list the findings
 *   scanboard tool codeql --language python    # only that language (repeat for several): javascript, python, csharp, actions
 *   scanboard tool codeql --rebuild            # always rebuild the databases
 *   scanboard tool codeql --report md,html     # also write <dataDir>/codeql/results.md / results.html (or one of them)
 *   scanboard tool codeql --report-only        # no scan: rewrite the reports from the last results (default md,html)
 *   scanboard tool codeql --update-queries     # get the latest query packs first
 *
 * The CLI comes from $CODEQL, then PATH, then %LOCALAPPDATA%\codeql-home\codeql (a folder of its own: see
 * warnCrowdedInstall), then %LOCALAPPDATA%\codeql. Each language's query pack (codeql/javascript-queries…: the queries
 * and their library models, not a vulnerability feed) is downloaded only when it isn't installed, every
 * codeql.packCheckDays (14), or with --update-queries (its query-pack.json records the last check). Each language has
 * its database, fingerprint, pack state and SARIF in <dataDir>/codeql/<language>/; the reports, all languages
 * together, are <dataDir>/codeql/results.md / .html (git-ignored). Exits 1 when it finds anything, 2 on a usage error,
 * a missing CLI or a scan already running.
 *
 * The workflows are analyzed beside the projects' languages: when their database can't be built or queried (on
 * Windows the extractor is a PowerShell script, which the execution policy can stop), they're reported as not
 * analyzed, without results, and the other languages' scan counts. Alone (--language actions, or a repository with no
 * other language), that failure is the scan's.
 *
 * The extractors read what git sees, as Semgrep and SonarQube do (and GitHub code scanning, on a fresh checkout): CodeQL
 * itself walks every file under the root, so what git ignores (build output, coverage reports, local data) is added to
 * its paths-ignore, after codeql.pathsIgnore and the data folder.
 *
 * CodeQL can't update a database incrementally, so any change means a full rebuild. To skip the rebuild when nothing
 * changed, each language fingerprints its sources among the files git sees (tracked plus untracked, not ignored; every
 * file for JavaScript), the CLI and the config, without the ignored paths: those are never extracted, and .gitignore,
 * which decides them, is among the files fingerprinted.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createSteps, fmt } from './cli-steps.mjs';
import { CODEQL_NOT_FOUND, crowdedAdvice, crowdedInstall, locateCodeql } from './codeql-cli.mjs';
import { CODEQL_LANGUAGE_NAMES, CODEQL_LANGUAGES, codeqlLanguages, type CodeqlLanguage } from './codeql-languages.mjs';
import { loadProjectOrExit } from './config.mjs';
import {
  REPORT_FORMATS,
  loadFindings,
  plain,
  severityLabel,
  where,
  writeReports,
  type ReportFormat,
  type ReportMeta,
} from './codeql-report.mjs';
import { byCodeUnit } from './text.mjs';

const USAGE = `Usage: scanboard tool codeql [--language <l>]... [--rebuild] [--update-queries] [--report md|html|md,html] [--report-only]

  --language <l>     only this language: ${CODEQL_LANGUAGE_NAMES.join(', ')} (default: those of the repository's projects)
  --rebuild          always rebuild the CodeQL databases (default: only when their sources changed)
  --update-queries   download the latest query packs first (default: the installed ones; downloaded if there's none)
  --report <fmt>     also write a report: md, html, or both (comma-separated or repeated)
  --report-only      skip the scan and rewrite the reports from the last results.sarif (default formats: md,html)
  -h, --help`;

let args: {
  language?: string[];
  rebuild?: boolean;
  'update-queries'?: boolean;
  report?: string[];
  'report-only'?: boolean;
  help?: boolean;
};
try {
  args = parseArgs({
    options: {
      language: { type: 'string', multiple: true },
      rebuild: { type: 'boolean' },
      'update-queries': { type: 'boolean' },
      report: { type: 'string', multiple: true },
      'report-only': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  }).values;
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (args.help) {
  console.log(USAGE);
  process.exit(0);
}

const reportOnly = !!args['report-only'];
const formats = [
  ...new Set((args.report ?? (reportOnly ? ['md,html'] : [])).flatMap((r) => r.split(',')).map((r) => r.trim().toLowerCase())),
];
const badFormat = formats.find((f) => !REPORT_FORMATS.includes(f as ReportFormat));
if (badFormat !== undefined) {
  console.error(`Unknown report format "${badFormat}": use ${REPORT_FORMATS.join(', ')} (comma-separated for both).\n\n${USAGE}`);
  process.exit(2);
}
if (reportOnly && (args.rebuild || args['update-queries'])) {
  console.error('--report-only skips the scan, so --rebuild and --update-queries have no effect: drop one of them.');
  process.exit(2);
}
const reportFormats = formats as ReportFormat[];

const project = loadProjectOrExit();
const { root } = project;
const out = project.dirs.codeql;
const reportBase = join(out, 'results');
const config = join(out, 'config.yml');

const unknownLanguage = args.language?.find((l) => !(CODEQL_LANGUAGE_NAMES as string[]).includes(l));
if (unknownLanguage !== undefined) {
  console.error(`Unknown language "${unknownLanguage}": use ${CODEQL_LANGUAGE_NAMES.join(', ')}.\n\n${USAGE}`);
  process.exit(2);
}
const languages: CodeqlLanguage[] = args.language?.length
  ? CODEQL_LANGUAGE_NAMES.filter((l) => args.language!.includes(l))
  : codeqlLanguages(project.projects, project.workflows);
if (!languages.length) {
  console.error(
    `No language to analyze: none of the projects (${project.projects.map((p) => `${p.type} ${p.path}`).join(', ')}) is in a language this scan covers.`,
  );
  process.exit(2);
}

/** Where one language keeps its database, fingerprint, query pack state and results. */
const dirOf = (l: CodeqlLanguage) => {
  const dir = join(out, l);
  return {
    dir,
    db: join(dir, 'db'),
    fingerprint: join(dir, 'db.fingerprint'),
    sarif: join(dir, 'results.sarif'),
    packState: join(dir, 'query-pack.json'),
  };
};

/** how often to look for a newer query pack: new ones come out every couple of weeks */
const PACK_CHECK_DAYS = project.config.codeql.packCheckDays;
/** codeql.quality: the code-quality suite too */
const quality = project.config.codeql.quality;
const suitesOf = (lang: (typeof CODEQL_LANGUAGES)[CodeqlLanguage]) => (quality ? [lang.suite, lang.qualitySuite] : [lang.suite]);
interface PackState {
  version?: string;
  /** when a download of the latest pack last succeeded (ms) */
  checkedAt?: number;
}

/**
 * The newest installed version of a query pack, from the local pack cache (no network), or undefined if there's
 * none. In `resolve packs` the cache is the step that lists versions per pack: found[name][version].
 */
function installedPack(cli: string, queryPack: string): string | undefined {
  const r = spawnSync(cli, ['resolve', 'packs', '--kind=query', '--format=json'], { cwd: root, encoding: 'utf8' });
  let steps: { type: string; found?: Record<string, Record<string, unknown>> }[];
  try {
    steps = (JSON.parse(r.stdout) as { steps: typeof steps }).steps;
  } catch {
    return undefined;
  }
  const versions = steps.filter((s) => s.type === 'by-name-and-version').flatMap((s) => Object.keys(s.found?.[queryPack] ?? {}));
  const num = (v: string) => v.split(/[.-]/).map((p) => Number.parseInt(p, 10) || 0);
  const newer = (a: string, b: string) => {
    const [x, y] = [num(a), num(b)];
    for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
    return 0;
  };
  return versions.sort(newer).at(-1);
}
/** Why the workflows' database often can't be built on Windows, and what to do: the user's choice, never done here. */
const ACTIONS_ON_WINDOWS =
  'on Windows its extractor is a PowerShell script (codeql\\actions\\tools\\autobuild-impl.ps1): the execution policy stops it when the CLI was unpacked from a downloaded zip ("AuthorizationManager check failed"). Unblock-File on the CodeQL folder allows it, if your policy does';
const forceRebuild = !!args.rebuild;
const updateQueries = !!args['update-queries'];

// locate the CLI, then per language: query pack, database, queries; then read the results (and write the reports)
const { log, step, elapsed } = createSteps((reportOnly ? 1 : 2 + 3 * languages.length) + (reportFormats.length ? 1 : 0));

function findCli(): string {
  const cli = locateCodeql();
  if (cli) return cli;
  console.error(CODEQL_NOT_FOUND);
  process.exit(2);
}

/** See crowdedInstall: a CLI in a crowded folder makes every command walk that folder's neighbours. */
function warnCrowdedInstall(cli: string): void {
  const crowded = crowdedInstall(cli);
  if (crowded) log(`  ⚠ ${crowdedAdvice(crowded)}`);
}

/** A CodeQL command that failed: the scan's failure, or only its language's when that one is optional. */
class Failed extends Error {
  constructor(
    message: string,
    readonly code: number,
  ) {
    super(message);
  }
}

function codeql(cli: string, args: string[]) {
  log(`$ codeql ${args.join(' ')}`);
  const r = spawnSync(cli, args, { cwd: root, stdio: 'inherit' });
  if (r.status !== 0) throw new Failed(`codeql exited with ${r.status ?? r.signal ?? r.error?.message}`, r.status ?? 1);
}

function git(args: string[]): string | undefined {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : undefined;
}

/**
 * What git ignores in the repository, as `git ls-files --ignored` names it: a folder once (without its slash) when all
 * of it is ignored, else each file. Nothing when git can't tell (not a repository).
 */
function gitIgnored(): string[] {
  const r = spawnSync('git', ['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--directory'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (r.status !== 0) return [];
  return [
    ...new Set(
      r.stdout
        .split('\0')
        .filter(Boolean)
        .map((p) => p.replace(/\/$/, '')),
    ),
  ].sort(byCodeUnit);
}

/**
 * Hash of everything a database depends on: its source files among those git sees (`sources`: all of them when
 * undefined), the CLI and the extractor config.
 */
function sourceFingerprint(cli: string, configText: string, sources?: RegExp): { hash: string; files: number } {
  const ls = spawnSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (ls.status !== 0) throw new Error(`git ls-files failed: ${ls.stderr}`);
  // the data folder, when not git-ignored: the scan's own output (lock, database, SARIF) would change it every run
  const data = project.dataInProject && `${project.dataInProject.replace(/\/$/, '')}/`;
  const files = ls.stdout
    .split('\0')
    .filter((f) => f && (!data || !f.startsWith(data)) && (!sources || sources.test(f)))
    .sort();
  const h = createHash('sha256')
    .update(`cli:${cli}:${statSync(cli, { throwIfNoEntry: false })?.mtimeMs ?? ''}\n`)
    .update(`config:${configText}\n`);
  let count = 0;
  for (const f of files) {
    // read directly rather than checking first: a check followed by a read races with a change in between
    let data: Buffer;
    try {
      data = readFileSync(join(root, f));
    } catch (e) {
      if (isMissing(e)) continue; // deleted from the working tree, or a submodule (a directory)
      throw e;
    }
    h.update(`${f}\0`).update(data).update('\0');
    count++;
  }
  return { hash: h.digest('hex'), files: count };
}

function isMissing(e: unknown): boolean {
  return ['ENOENT', 'EISDIR'].includes((e as NodeJS.ErrnoException).code ?? '');
}

/** The file's text, or '' if it doesn't exist. */
function readIfExists(path: string): string {
  try {
    return readFileSync(path, 'utf8');
  } catch (e) {
    if (isMissing(e)) return '';
    throw e;
  }
}

const meta: ReportMeta = [];
/** the optional languages whose scan failed: no results of theirs, the others' count */
const notAnalyzed: CodeqlLanguage[] = [];

log(
  `CodeQL ${reportOnly ? 'report' : 'scan'} · ${languages.map((l) => CODEQL_LANGUAGES[l].label).join(', ')} · root ${root}${forceRebuild ? ' · --rebuild' : ''}${reportFormats.length ? ` · report ${reportFormats.join(',')}` : ''}`,
);
mkdirSync(out, { recursive: true });

if (reportOnly) {
  const lock = join(out, 'scan.lock');
  if (existsSync(lock)) log(`  note: a scan is running (${lock}); this report uses the previous results`);
} else {
  const cli = step('Locate CodeQL CLI', () => {
    const found = findCli();
    log(`  using ${found}`);
    warnCrowdedInstall(found);
    return found;
  });

  // one scan at a time: two would rebuild the same database under each other
  const lock = join(out, 'scan.lock');
  try {
    writeFileSync(lock, `${process.pid}\n`, { flag: 'wx' });
  } catch {
    console.error(`Another CodeQL scan is running (${lock} exists). If none is, a scan crashed: delete the file and retry.`);
    process.exit(2);
  }
  process.on('exit', () => rmSync(lock, { force: true }));
  process.on('SIGINT', () => process.exit(130));

  // 0.2.0 kept one JavaScript database at the top of the folder: each language now has its own (one rebuild)
  const old = ['db', 'db.fingerprint', 'results.sarif', 'query-pack.json'].map((f) => join(out, f)).filter((f) => existsSync(f));
  if (old.length) {
    log('  removing the database of the previous layout: each language now has a folder of its own');
    for (const f of old) rmSync(f, { recursive: true, force: true });
  }

  // what the extractors skip: codeql.pathsIgnore (dependencies, build output, …), the data folder when it's inside, and
  // whatever git ignores. The fingerprint takes the first two only (see the top of this file).
  const ignored = [...new Set([...project.config.codeql.pathsIgnore, ...(project.dataInProject ? [project.dataInProject] : [])])];
  const yaml = (paths: string[]) => ['paths-ignore:', ...paths.map((p) => `  - ${JSON.stringify(p)}`), ''].join('\n');
  const configText = yaml(ignored);
  const byGit = gitIgnored().filter((p) => !ignored.includes(p));
  writeFileSync(config, yaml([...ignored, ...byGit]));
  if (byGit.length)
    log(`  skipped as git ignores them: ${byGit.length > 8 ? `${byGit.slice(0, 8).join(', ')}, … (${byGit.length})` : byGit.join(', ')}`);

  // the state of the code being scanned: read now, when the sources are fingerprinted (a commit made while the scan
  // runs, which takes many minutes, must not be reported as the one scanned)
  const head = git(['rev-parse', '--short', 'HEAD']);
  const dirty = git(['status', '--porcelain']);
  if (head) meta.push(['Commit', `${head}${dirty ? ' + uncommitted changes' : ''}`]);

  const scan = (language: CodeqlLanguage) => {
    const lang = CODEQL_LANGUAGES[language];
    const paths = dirOf(language);
    mkdirSync(paths.dir, { recursive: true });

    // the installed pack is used as is; every PACK_CHECK_DAYS days (or with --update-queries) the latest is downloaded
    const packVersion = step(`${lang.label}: query pack`, () => {
      let state: PackState = {};
      try {
        state = JSON.parse(readFileSync(paths.packState, 'utf8')) as PackState;
      } catch {
        // never checked by this script
      }
      const have = installedPack(cli, lang.pack);
      const days = state.checkedAt ? Math.floor((Date.now() - state.checkedAt) / 86_400_000) : undefined;
      if (have && !updateQueries && days !== undefined && days <= PACK_CHECK_DAYS)
        log(`  ${lang.pack}@${have}, checked for updates ${days} day(s) ago (every ${PACK_CHECK_DAYS} days; --update-queries now)`);
      else {
        const why = !have
          ? 'not installed'
          : updateQueries
            ? '--update-queries'
            : days === undefined
              ? 'never checked for updates'
              : `last checked ${days} days ago`;
        log(`  ${why}: downloading the latest ${lang.pack}`);
        log(`$ codeql pack download ${lang.pack}`);
        const r = spawnSync(cli, ['pack', 'download', lang.pack], { cwd: root, stdio: 'inherit' });
        if (r.status === 0) state = { checkedAt: Date.now() };
        else if (!have)
          throw new Failed(
            `codeql pack download exited with ${r.status ?? r.signal ?? r.error?.message}, and no pack is installed`,
            r.status ?? 1,
          );
        else log(`  ⚠ download failed (exit ${r.status}), offline? Using the installed ${have}; the next scan tries again`);
      }
      const version = installedPack(cli, lang.pack) ?? have;
      // for `scanboard`, which shows the pack and its last check in the report
      writeFileSync(paths.packState, JSON.stringify({ version, checkedAt: state.checkedAt } satisfies PackState, null, 2));
      return version;
    });

    const dbState = step(`${lang.label}: database`, () => {
      const fp = sourceFingerprint(cli, configText, lang.sources);
      const dbExists = existsSync(join(paths.db, 'codeql-database.yml'));
      const previous = readIfExists(paths.fingerprint).trim();
      log(`  fingerprint ${fp.hash.slice(0, 12)} over ${fp.files} files (previous: ${previous ? previous.slice(0, 12) : 'none'})`);

      if (!forceRebuild && dbExists && previous === fp.hash) {
        log('  sources unchanged since the last build: reusing the database (pass --rebuild to force)');
        return 'reused (sources unchanged)';
      }
      const why = forceRebuild ? '--rebuild given' : !dbExists ? 'no database yet' : 'sources changed';
      log(`  rebuilding: ${why}`);
      rmSync(paths.fingerprint, { force: true }); // a failed build must not leave a fingerprint that matches a broken database
      codeql(cli, [
        'database',
        'create',
        paths.db,
        `--language=${lang.cli}`,
        ...lang.createArgs,
        `--source-root=${root}`,
        `--codescanning-config=${config}`,
        '--overwrite',
        '--quiet', // otherwise one line per extracted file
      ]);
      writeFileSync(paths.fingerprint, `${fp.hash}\n`);
      return `rebuilt (${why})`;
    });

    step(`${lang.label}: ${quality ? 'security-extended and code-quality' : 'security-extended'} queries`, () => {
      codeql(cli, [
        'database',
        'analyze',
        paths.db,
        // never --download: the "query pack" step made sure it's installed, without a registry check every run
        ...suitesOf(lang),
        '--format=sarif-latest',
        `--output=${paths.sarif}`,
        '--sarif-add-snippets', // the code around each location, for the reports
        '--sarif-include-query-help=always', // each rule's explanation and fix advice, for the reports
      ]);
    });

    meta.push([`${lang.label} database`, dbState]);
    if (packVersion) meta.push([`${lang.label} query pack`, `${lang.pack}@${packVersion}`]);
  };

  // one language after the other: each database build takes a lot of memory
  for (const language of languages) {
    try {
      scan(language);
    } catch (e) {
      if (!(e instanceof Failed)) throw e;
      log(`✖ ${e.message} after ${fmt(elapsed())}`);
      const lang = CODEQL_LANGUAGES[language];
      if (!lang.optional || languages.length === 1) process.exit(e.code);
      // results of an earlier scan must not pass for this one's
      rmSync(dirOf(language).sarif, { force: true });
      notAnalyzed.push(language);
      log(`  ⚠ ${lang.label} not analyzed: the scan goes on without it`);
      if (language === 'actions' && process.platform === 'win32') log(`    ${ACTIONS_ON_WINDOWS}`);
      meta.push([`${lang.label}`, `not analyzed (${e.message})`]);
    }
  }
}

const results = step('Read SARIF results', () =>
  languages
    .filter((l) => !notAnalyzed.includes(l))
    .flatMap((l) => {
      const loaded = loadFindings(dirOf(l).sarif, root);
      return loaded ? [{ language: l, ...loaded }] : [];
    }),
);
if (!results.length) {
  // only with --report-only: a scan always writes the files
  console.error(`No results yet in ${out}: run a scan first (scanboard tool codeql --report ${reportFormats.join(',') || 'md,html'}).`);
  process.exit(2);
}
const findings = results.flatMap((r) => r.findings);
meta.unshift(['Scan finished', new Date(Math.max(...results.map((r) => r.info.scanTime))).toLocaleString('en-GB')]);
for (const r of results) {
  const lang = CODEQL_LANGUAGES[r.language];
  meta.push([`${lang.label} query suite`, suitesOf(lang).join(', ')]);
  meta.push([`${lang.label} rules run`, String(r.info.rulesRun)]);
  if (r.info.filesExtracted !== undefined) meta.push([`${lang.label} files scanned`, String(r.info.filesExtracted)]);
  meta.push([`${lang.label} SARIF`, dirOf(r.language).sarif]);
}
const version = results.find((r) => r.info.codeqlVersion)?.info.codeqlVersion;
if (version) meta.push(['CodeQL', version]);
if (!reportOnly) meta.push(['Duration', fmt(elapsed())]);

const reports = reportFormats.length
  ? step(`Write ${reportFormats.join(' + ')} report`, () => writeReports(reportFormats, reportBase, findings, meta, root))
  : new Map<ReportFormat, string>();

console.log(`\n${findings.length} finding(s)`);
if (notAnalyzed.length) console.log(`Not analyzed (see above): ${notAnalyzed.map((l) => CODEQL_LANGUAGES[l].label).join(', ')}`);
for (const f of findings) {
  console.log(`  [${severityLabel(f)}] ${f.ruleId}  ${where(f.loc)}\n    ${plain(f.message).split('\n')[0]}`);
}

console.log('\nOutput:');
for (const r of results) console.log(`  SARIF     ${dirOf(r.language).sarif}`);
if (reports.has('md')) console.log(`  Markdown  ${reports.get('md')}   (Ctrl+Shift+V in VS Code for the preview)`);
if (reports.has('html')) console.log(`  HTML      ${pathToFileURL(reports.get('html')!).href}`);
if (!reports.size) console.log('  (add --report md,html for a readable report)');
console.log();
log(`Done in ${fmt(elapsed())}`);
process.exit(findings.length ? 1 : 0);
