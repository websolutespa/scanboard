# Plan: code quality with SonarQube

Written 2026-12-09, on the `sonarqube` branch, after a spike on scanboard itself. Milestone 9 of the
[roadmap](roadmap.md). Its outcome goes in the CHANGELOG, and the roadmap is updated, when the branch is merged.

## Why

Every check so far answers "is this code safe?". This one answers "is this code in good shape?": bugs that aren't
vulnerabilities, code smells, duplication, complexity, technical debt. SonarQube is the reference for that, and its
Community Build is free (LGPL-3.0) for any code, private and client code included (unlike CodeQL).

It widens what scanboard is: from a security board to a security board with a quality section. The security part
keeps its rules (findings, exit codes, baselines); quality sits next to it without changing how security is counted.

## What the spike settled (2026-12-09)

`sonarqube:community` (Community Build 26.12.0.136340) and `sonarsource/sonar-scanner-cli`, both in Docker Desktop
29.10 on Windows, on scanboard at a6115b7.

- **Every SonarQube analysis needs a server.** The scanner only collects the files and uploads them; the server
  computes the issues and the measures. So a "local tool like CodeQL" doesn't exist for SonarQube: the choice is only
  which scanner feeds which server.
- **The SonarQube CLI (`sonar`, 1.14) is not that tool.** It's a client of a SonarQube server. On its own it only runs
  `analyze secrets`, which gitleaks covers. Its interesting commands (`architecture`, `analyze agentic`/Vortex,
  `remediate`) are SonarQube Cloud only, which means sending the source code to SonarSource: against the roadmap's
  rule. Pointed at a local server, it adds nothing that the server's web API doesn't give scanboard directly.
- **The server in Docker works with no hand setup.** It was UP 33 s after `docker run`, on its embedded H2 database,
  with no Elasticsearch `vm.max_map_count` problem on Docker Desktop. Changing the default admin password and creating
  a global analysis token both work through the API (`api/users/change_password`, `api/user_tokens/generate`).
- **The scanner in Docker needs no Java on the host** (there is none on the spike machine). The sources are mounted
  read-only; its working directory is pointed into the container (`sonar.working.directory=/tmp/scannerwork`). Scan:
  43 s with an empty cache (it downloads every analyzer from the server), **28 s** with the analyzers kept in a Docker
  volume, of which 12 s is the JavaScript/TypeScript analysis and 6 s is `git blame`. The server then processes the
  report in a few seconds.
- **C# isn't analyzed by this scanner.** It says so: "Your project contains C# files which cannot be analyzed with
  the scanner you are using. To analyze C# or VB.NET, you must use the SonarScanner for .NET", which wraps a real
  build (`begin`, `dotnet build`, `end`). JavaScript/TypeScript, Python, PHP, CSS, HTML, Docker and IaC need no
  build.
- **No architecture analysis in Community Build** (`/api/architecture` is a 404, no feature listed). Structure can
  only be judged indirectly: complexity per file, duplication, size.
- **The security overlap is noise, not duplicates.** On scanboard, Semgrep and CodeQL had nothing open (2026-12-02).
  Of SonarQube's 68 issues, the 25 security ones were all one rule, `typescript:S4036` "OS commands should not rely on
  PATH resolution": noise for a CLI whose job is running `git`, `docker` and `pnpm`. Community Build has no taint
  analysis (that's the paid editions), so its security rules are patterns that Semgrep and CodeQL already cover
  better.
- **What it adds is quality:** 9 high reliability bugs (`typescript:S2871`, `sort()` without a compare function), 33
  regular expressions with super-linear backtracking (`typescript:S8786`), and measures no check gives today: 7,393
  lines of code, 806 functions, cognitive complexity 2,881, duplication 0%, technical debt 662 min, maintainability A,
  reliability D. Rules active in the default "Sonar way" profiles: TypeScript 199, Python 235, PHP 78, C# 121.

## What phase 1 settled (2026-12-09)

The four points left open by the first spike, on a server set up as decided below (its own Docker network, the port
on `127.0.0.1` only, a data volume, the scanner's cache volume), on scanboard at 561a1d9.

- **SCM stays on: SonarQube needs git to skip what git ignores.** On a repository with a tracked, an untracked and a
  git-ignored file, all with the same bug: with SCM on, the tracked and untracked files were analyzed and the ignored
  one wasn't; with `sonar.scm.disabled=true` the ignored file was analyzed too, and 29 files under `.git/` were
  indexed. On scanboard, git's ignore rules kept 5,203 files out (`node_modules`, `.scanboard`, `dist`) with no
  exclusion of ours. The cost, `git blame`, is paid once: the first analysis of the whole repository blamed its 79
  source files in 7 s; the next ones blamed none, since the server keeps each file's blame and only redoes changed
  files. So the data volume must outlive the container, and exclusions are only needed for tracked files that aren't
  ours to judge (test fixtures, vendored code).
- **The embedded database can't be upgraded, not even by one release.** A server on 26.11 and one on 25.12, each with
  an analyzed project, then the 26.12 image on the same volume: both stuck in `DB_MIGRATION_NEEDED`, and
  `api/system/migrate_db` answers "Upgrade is not supported on embedded database". The API is unusable until the volume
  is replaced. Community Build has a release every month. Recreating the container on the _same_ image keeps
  everything (password, projects, blame).
- **Memory.** The server holds 3.8 GiB with SonarQube's defaults, at rest and while processing (Elasticsearch, the web
  server and the Compute Engine are three JVMs). With smaller heaps (`SONAR_WEB_JAVAOPTS=-Xmx512m`,
  `SONAR_CE_JAVAOPTS=-Xmx768m`, `SONAR_SEARCH_JAVAOPTS=-Xms384m -Xmx384m`) it peaked at 2.0 GiB, with the same 68
  issues. The scanner peaks at 2.0–2.3 GiB whatever its own heap (`-Xmx512m` changed nothing): the Node process that
  analyzes JavaScript/TypeScript is most of it. Run in parallel with `scanboard semgrep codeql` (CodeQL rebuilding its
  database), the scan took 39 s as alone, Semgrep's container peaked at 0.5 GiB, and the host's memory in use went from
  24.2 to 27.6 GB (of 31). No need for `sonarqube` to wait for `codeql`.
- **No quality gate wait.** With `sonar.qualitygate.wait=true` the scanner does wait for the server to process the
  report, but a failed gate makes it print "EXECUTION FAILURE" and exit 3; a real failure (an invalid token) exits 1.
  Telling them apart by exit code would rely on something undocumented, for a gate scanboard doesn't use. Instead:
  `sonar.scanner.metadataFilePath` into the check's output folder, then `api/ce/task?id=<ceTaskId>` until it's done
  (2.8 s for scanboard). A non-zero scanner exit then always means "SonarQube failed".
- Also: restarting a stopped server on its volume takes about 30 s; the update centre can only be turned off at start
  (`SONAR_UPDATECENTER_ACTIVATE=false`), not through the API. Images: `sonarqube:community` is 26.12.0.136340
  (`sha256:94ee8e7807f7…`), `sonarsource/sonar-scanner-cli:latest` is SonarScanner CLI 8.5.0.16571
  (`sha256:8bb84373f003…`).

## What phase 2 changed (2026-12-09)

`src/sonarqube-server.mts` (the images, the server's lifecycle, the API client, the reading of its answers) and
`src/sonarqube.mts` (`scanboard tool sonarqube`), tested with Docker and SonarQube's API faked from responses recorded
from 26.12 (`test/samples/sonarqube-*.json`), then run for real on scanboard: 43 issues (the spike's 68 without the 25
security ones), a first run in 1 min 33 s with the server's creation, 65 s from a stopped server. Where it departs from
the plan below:

- **No metadata file, no writable mount.** The scanner's image runs as a user of its own, which may not write to a
  folder mounted from a Linux host. The task to wait for is the project's first one newer than its last before the scan
  (`api/ce/component`), so the repository is the scanner's only mount, read-only.
- **`node_modules` always left out.** git ignores it, but the scanner walks a folder before asking git: on scanboard,
  278 warnings, one per pnpm link (Windows junctions, broken inside the container). `**/node_modules/**` in the
  exclusions removes the walk and the warnings.
- **Elasticsearch without memory-mapped files** (`-Dnode.store.allow_mmap=false`), so a Linux host doesn't need
  `vm.max_map_count` raised. Checked on Docker Desktop (Windows); not yet on a Linux host.
- **The password reaches Docker through a label file** (`--label-file`, deleted at once), never the command line. A
  password that doesn't log in (a scan stopped before setting it: admin/admin still works) is set then; otherwise the
  server is recreated.
- **The scanner's image is amd64 only** (12.5.0.4351, SonarScanner CLI 8.5.0): emulated on Apple silicon. The server's
  is multi-arch. (Changed since: on arm64 Linux it didn't start at all. The scanner is now SonarSource's zip for
  Docker's architecture, run in Node.js' image: `src/sonar-scanner.mts`.)
- **Config ahead of phase 5:** `sonarqube.exclusions` and `sonarqube.keepServer` in `scanboard.json` and its schema
  (a comma in a glob refused: SonarQube reads them as one comma-separated list), `dirs.sonarqube`, and `sonarqube` among
  the tools of `scanboard tool`. The check itself joins `checks` in phase 4, with its runner.
- Shared on the way: Semgrep's "hash of the matched code" is `src/code-key.mts` (same hashes, IDs unchanged);
  `openInBrowser` moved to `cli-steps.mts`, whose steps can now be async.

## What phase 3 changed (2026-12-09)

`fromSonarqube` in `findings.mts`, as "Findings and IDs" below says, its IDs pinned in the ID snapshot. Run for real
with `scanboard sonarqube` on scanboard: 43 findings (9 high, 34 medium), 65 s. Where it departs from the plan:

- **The check joined `checks` here, not in phase 4.** A finding's `check` is typed by the list of checks, and every
  check needs its runner: so `sonarqube` is in `ALL_CHECKS` (not in the defaults: `init` and existing configs don't
  change), the schema's list, and `run.mts` has its runner (target: the lines of code and languages, and what wasn't
  read or analyzed). Until phase 4, its findings sit with the security ones in the open findings and the exit code.
- **Details of the conversion:** an issue with no impact left once security's are dropped is a `note`; a severity
  SonarQube adds later is `medium`; an issue on the project as a whole has no file, area `config`, location "the
  project as a whole". The rule's page, from its repository (`Web` is html, `csharpsquid` csharp…); none for a
  repository rules.sonarsource.com doesn't have.
- The summary's column of check names is as wide as `sonarqube`.

## What phase 4 changed (2026-12-09)

The board, as "The board" below says. Run for real on scanboard: the 43 SonarQube findings in the Code quality section
of both reports, `Open findings` and the tiles with the 12 security ones only, the exit code set by those 12. Where
it departs from the plan, or adds to it:

- **`QUALITY_CHECKS` and `isQuality` in `findings.mts`, and `sides()`,** which splits the suppression result
  into security and quality (open and suppressed each). Everything that shows or counts findings goes through them.
- **`findings.json`: `open` is security only; the quality findings are a `quality` list next to it** (same shape,
  `"new": true` included), not mixed into `open` with their check. A script or CI step that counts `open` keeps
  counting what decides the exit code, and the scanboard-fix skill's default ("every open finding") doesn't turn into
  43 quality fixes. `suppressed` and `fixed` stay one list each: every entry has its check. The measures are in the
  check's `checks[]` entry, as `quality` (`measures`, `mostComplex`, `mostDuplicated`); the same field on
  `checks/sonarqube.json`.
- **The baseline doesn't keep quality findings either:** `--save-baseline` skips quality checks (it would say "the
  findings of sonarqube are accepted" for findings that never count).
- **SARIF:** scanboard's run keeps the security findings; each quality check with findings gets a run of its own,
  tool `SonarQube` with the server's version. Its rules carry GitHub's `problem.severity` (error, warning,
  recommendation) and the tags `quality` and the check, no `security-severity`.
- **The measures:** both ratings (A–E), lines of code by language, functions, cyclomatic and cognitive complexity
  (each also per function), duplicated lines and blocks, technical debt in SonarQube's 8-hour days and its ratio;
  then the ten most complex and most duplicated files. The section appears once a quality check has measured or found
  something, not while it's only configured.
- **HTML:** the filterable list is now a "board", one per side, each with its own tabs, text filter and chips; the
  quality board's filters live in the URL under `quality-`, security's unprefixed as before. A link to a finding opens
  it on its own board. The Findings heading reads "Security findings" when the quality section is there.
- **Summary:** `Open findings` counts security; a `Code quality findings` line follows, with new, fixed and
  suppressed for quality. `For the exit code: n of m` counts out of the security findings.

## What phase 5 changed (2026-12-09)

doctor, README, CHANGELOG (under "Unreleased": the version is bumped at release, as before), the skill's recipe, the
package description and keywords. Config and schema were done in phases 2 and 3. Where it departs from the plan:

- **doctor's memory line has two levels:** a warning below 4 GB (the server and the scanner alone peak at about
  4 GiB: the scan would likely fail), a note below 6 (enough for SonarQube, tight next to the other checks). A warning
  means "something to look at" and exit 1 in doctor, which 5 GB on a machine that runs fine shouldn't cause. Docker's
  memory unknown: no line. The server line says its state (not created yet, stopped, running and holding about 2 GiB,
  created from another SonarQube) and which images the first scan still pulls; checked against this machine's Docker.
- **The skill handles quality findings only when asked** (`/scanboard-fix quality` or `sonarqube`): its default
  stays the security findings, since quality fixes are refactoring nobody asked for by running the skill. The recipe
  covers the rules this repository's run found: `sort()` without a compare function (keep the order the code relied
  on; `localeCompare` changes it), regular expressions that may backtrack (rewrite when the input is outside
  control, suppress with that reason when it's a short trusted string), complexity and duplication (only clearly
  simpler, a large refactor escalated). Commits start `quality:`.

## What phase 6 changed (2026-12-09): C# and VB.NET

Tried on the `dotnet-sln` fixture and on a real, private .NET repository (7 projects, two pairs with the same name in
`src/` and `tests/`; about 9,000 lines of C#, 2,000 of JavaScript, Razor and CSS), with SonarScanner for .NET 12.1.0
against the server of phase 2. What decided the design:

- **On this machine, not in a container.** The build needs the project's SDK (its `global.json`) and its NuGet feeds
  with their credentials, which only this machine has. SonarScanner for .NET is a dotnet tool: scanboard installs it
  at a pinned version into the data folder (`dotnet tool install --tool-path`, from nuget.org, once). Its Java comes
  from the SonarQube server (JRE provisioning, 3 s the first time): no Java to install, nothing from the internet.
- **The token by the environment only.** `SONAR_TOKEN` alone isn't read by this scanner; `SONARQUBE_SCANNER_PARAMS`
  (JSON of properties) is, for begin and end; the build doesn't get it.
- **Nothing installed into the user's MSBuild folders.** `begin` writes `SonarQube.Integration.ImportBefore.targets`
  into `%LOCALAPPDATA%\Microsoft\MSBuild\*\…\ImportBefore\` (every MSBuild version), where it stays and is evaluated by
  every build on the machine. `/install:false` skips that; the build imports the scanner's targets itself
  (`CustomBeforeMicrosoftCommonTargets`, `SonarQubeTempPath` pointing at begin's folder).
- **A copy, not the repository, is built.** `--artifacts-path` (bin and obj out of the tree) breaks on same-named
  projects: they share `artifacts/obj/<name>`, and the real repository failed to compile with it, Sonar or not.
  Building in place would write bin/obj into the tree and collide with a running app's locked files. So the files git
  sees (tracked and untracked, as they are now; not the data folder) are copied into `<dataDir>/sonarqube/dotnet/src`
  (0.5 s for 3.6 MB), built there with `--no-incremental` (an incremental build would skip the compiler, and the
  analysis with it), and removed after. The copy has no git: blame is off (`sonar.scm.disabled`), and each project's
  `bin/` and `obj/` are excluded (without that, 4 issues came from generated Razor files).
- **One analysis of everything** (`sonar.scanner.scanAll`): the scanner analyzes the copy's JavaScript, CSS, HTML,
  Docker and XML files with the C#, so a repository with dotnet projects isn't scanned by the CLI scanner too (two
  analyses of one project would each replace the other).
- **The projects' own Roslyn analyzers aren't imported** (`sonar.cs.roslyn.ignoreIssues`, and for VB): `CA1050`
  came with Sonar's own `S3903` for the same line. Sonar's C# rules run as analyzers in the build.
- **Fallbacks.** No .NET SDK, the scanner not installable, or no project that builds: the CLI scanner runs as for any
  repository and `notAnalyzed` says why; a project that doesn't build is named, the others analyzed.
  `notAnalyzed` now holds phrases (the language and why), the target "not analyzed: …".
- **Times:** fixture 13.5 s, the real repository 35–38 s (begin 1 s, build 6 s, end 22 s, processing 4 s), the server
  running. Its IDs stable across two runs (58); the repository untouched (`git status --ignored` the same).
- **doctor:** the .NET SDK is needed for `sonarqube` too when there are dotnet projects, and a note says they are
  built (a build runs the project's MSBuild targets and source generators, as `dotnet build` does).
- **Not done:** test files outside test projects (JavaScript tests in a .NET repository) aren't told apart:
  SonarScanner for .NET decides tests by MSBuild project, the rest by its path heuristic.

## What phase 7 changed (2026-12-10): coverage from the tests' own report

Without a report SonarQube counts every executable line as uncovered: its UI said 0.0% on every project. Running the
tests stays out of scope (scanboard doesn't know how, and they can have side effects); importing the report they
already write doesn't:

- **`sonarqube.coverage`**, by default each project's `coverage/lcov.info`, whatever its language. Two formats
  are read: LCOV (Vitest, Jest, c8, nyc, coverage.py's `coverage lcov`, coverlet, ReportGenerator) and Cobertura
  XML (coverage.py's `coverage xml`, coverlet, PHPUnit's `--coverage-cobertura`). Both are told apart by their
  content.
- **One generic report for every language.** SonarQube reads LCOV only in its JavaScript analyzer. Python reads
  Cobertura, and C# reads OpenCover or Visual Studio's format, each with its own property. Instead, scanboard
  converts every report into SonarQube's generic coverage format (`sonar.coverageReportPaths`), which the core
  imports for any language. Lines come with hits and branches (LCOV's BRDA, Cobertura's condition-coverage). When a
  line has two readings, the most of each counts: a file in two reports, two records, or a Cobertura class's
  methods' lines and then its own.
- **The paths rewritten.** Vitest and coverage.py on Windows write `src\a.ts`, ReportGenerator absolute paths, and
  Cobertura names relative to its `<source>` folders. Each path is resolved against the `<source>` folders, then
  the folder holding `coverage/`, then the root, and becomes repository-relative with forward slashes. Only the
  files git sees are kept: nothing outside the repository, no generated code under `obj/`, which the analysis doesn't
  index. Test files (`areas.tests` and test names) are left out too. The report is
  `<dataDir>/sonarqube/coverage/coverage.xml`. The Docker scanner gets it mounted read-only (`/tmp/coverage`);
  SonarScanner for .NET gets its path, and resolves it against the copy, which has the same relative paths.
- **No line past a file's end.** The generic importer fails the whole analysis on such a line, where the
  JavaScript analyzer only warned. A report older than an edit that shortened a file has them, so they're dropped.
- **A stale report is said, not dropped:** the files it covers that changed since it was written are counted, and
  the Coverage measure says so. Dropping it would hide coverage after any edit.
- **No report, no 0%:** the coverage measures are left out of the results, and the Coverage row says "not imported"
  and why (not found, neither LCOV nor Cobertura, none of its files in the repository).

## What phase 8 changed (2026-12-10): SonarQube's security issues reported

Decision 6 left SECURITY-impact issues out, on the idea that Semgrep and CodeQL cover them. On real repositories most
of them weren't found by CodeQL, so they're read now:

- **Every issue is read** (`impactSoftwareQualities` MAINTAINABILITY, RELIABILITY and SECURITY).
- **One with a security impact is a security finding** (`security: true`): on the security board, in the severity
  tiles, in scanboard's SARIF run, counted by `--fail-on` and kept by `--baseline`, its severity from its security
  impacts. The rest stay quality findings. `isQuality` is decided per finding: a quality check's finding is
  quality unless it's about security. The baseline keeps a quality check's security IDs only.
- **The security rating** joins the maintainability and reliability ones.
- **Hotspots stay out:** code to review, not issues.

## Decisions

1. **Docker for both, a server shared by all repositories.** One container, `scanboard-sonarqube`, started when a scan
   needs it, its data in the volume `scanboard-sonarqube-data`; the scanner's analyzers in `scanboard-sonarqube-cache`
   (the naming of `scanboard-trivy-cache`). One SonarQube project per repository, keyed like `--tmp`'s folder:
   `<folder name>-<6 hex of its path>`.
2. **Both images pinned by digest, as Trivy's** (`SONARQUBE_IMAGE`, `SONAR_SCANNER_IMAGE`): pulled only when missing,
   moved to a newer release with a scanboard release. A floating tag would replace the server's database every month
   (H2 can't be upgraded), and change the rules under the user's feet: findings "new" or "fixed" because SonarQube
   changed, not the code. Pinned, the rules move only when scanboard's version does.
3. **The server is disposable.** scanboard computes its own finding IDs and keeps its own history (`checks/`,
   `known.json`, the baseline), so nothing of value lives in SonarQube. The container carries the image it was created
   from as a label: when scanboard pins another one, or the server reports `DB_MIGRATION_NEEDED`, the container and its
   data volume are recreated (that scan pays the first-run costs: about 30 s of start-up, blame, the analyzers'
   download).
4. **Reachable from this machine only.** The web port is published on `127.0.0.1` only, on a port Docker picks
   (`-p 127.0.0.1::9000`, read back with `docker port`): no clash with a SonarQube the user already runs on 9000. The
   scanner reaches the server on a Docker network of its own (`scanboard-sonarqube`), not through the host.
5. **Credentials never in a file.** On creation scanboard sets a random admin password and keeps it as a label of the
   container (anyone who can read it can already `docker exec` into the container). Each scan creates an analysis
   token, passes it to the scanner by name only (`-e SONAR_TOKEN`, as Semgrep's token), and revokes it at the end.
6. **~~Quality only~~, changed by phase 8.** scanboard read only issues with a MAINTAINABILITY or RELIABILITY
   impact, leaving security to Semgrep, CodeQL and gitleaks. Since phase 8 the SECURITY ones are read too, as
   security findings; security hotspots still aren't. The default "Sonar way" profiles stay as they are: no profile for scanboard to
   maintain on the server.
7. **The check is `sonarqube`** (named by its tool, as `semgrep` and `codeql` are), **opt-in**: not in the default
   `checks`, and `init` doesn't add it. Existing configs stay as they are. `scanboard sonarqube` runs it once without
   adding it.
8. **Quality doesn't decide the exit code.** `--fail-on` and `--baseline` count security findings only. Quality
   findings still get IDs, suppressions, and "new" and "fixed since the previous run", exactly like the others.
9. **Smaller heaps, run in parallel.** The server is created with the heaps measured above (2.0 GiB instead of 3.8);
   the check runs alongside the others, `codeql` included.
10. **Server stopped after the scan, if the scan started it.** It holds about 2 GiB while it runs, and starting it
    again takes about 30 s. `"sonarqube": { "keepServer": true }` leaves it running for faster scans and for its web
    UI. If another repository's scan is using the server at that moment, it fails with "server stopped during the scan,
    run again" (rare, and said plainly).
11. **C# later**, as its own phase (below), done in phase 6: SonarScanner for .NET on a copy of the repository.

## How a scan runs (`src/sonarqube.mts`, `scanboard tool sonarqube`)

1. Docker running, else exit 2 (the check shows "Docker is not running", as semgrep's does).
2. Server: pull `SONARQUBE_IMAGE` if it's missing. If the container doesn't exist, or its label names another image,
   (re)create the container and its data volume with telemetry and the update centre off
   (`SONAR_TELEMETRY_ENABLE=false`, `SONAR_UPDATECENTER_ACTIVATE=false`) and the smaller heaps; then set the admin
   password. Start it if stopped; wait for `api/system/status` UP (timeout 3 min); `DB_MIGRATION_NEEDED` means
   recreate, as above. A name conflict on `docker run` means another scan is creating it: wait for UP.
3. Token: a `GLOBAL_ANALYSIS_TOKEN` named for this run.
4. Scan: pull `SONAR_SCANNER_IMAGE` if it's missing, run it on the repository mounted read-only (the only mount besides
   the cache volume), with the project key, `sonar.sources=.`, SCM on (git's ignore rules apply), `sonar.exclusions`
   (`**/node_modules/**` always, `sonarqube.exclusions` for tracked files that aren't ours to judge, the data folder
   when it's in the project) and the `areas.tests` folders and test file names as tests. The scanner's output goes to
   the check's log, as every tool's does.
5. Wait until the server has processed the analysis: `api/ce/component` until its queue is empty and its last task is
   newer than the one before the scan. Then read:
   - issues: `api/issues/search?components=<key>&impactSoftwareQualities=MAINTAINABILITY,RELIABILITY&issueStatuses=OPEN,CONFIRMED`,
     paged (500 a page; the API stops at 10,000, more is said as "partial", not hidden);
   - measures: `api/measures/component` (lines of code, functions, complexity, cognitive complexity, duplicated lines
     %, duplicated blocks, technical debt and its ratio, the three ratings) and `api/measures/component_tree` (the ten
     files with the highest cognitive complexity, the ten with the most duplicated lines);
   - for the rules found (`additionalFields=rules`): name and language.
6. Revoke the token; stop the server if this scan started it and `keepServer` is off.
7. Write `<dataDir>/sonarqube/results.json` (issues and measures, never source code: the code identifying an issue is
   hashed, as Semgrep's). Exit 0 clean, 1 issues, 2 usage error or Docker not running, 3 SonarQube failed.

Options of the tool on its own: `--keep-server` (this time), `--stop` (stop the server and exit), `--open` (start the
server, open the project in the browser and leave it running: SonarQube's own code viewer, with duplications side by
side, is the best way to explore the measures).

## Findings and IDs

- `fromSonarqube(results, areas)` in `findings.mts`: one finding per issue, check `sonarqube`, rule as SonarQube names
  it (`typescript:S2871`), title the rule's name, message as details, area from the file (as Semgrep's).
- Severity from the highest MAINTAINABILITY or RELIABILITY impact: BLOCKER critical, HIGH high, MEDIUM medium, LOW
  low, INFO note.
- ID: `sonarqube-<8 hex>` of rule, file and the trimmed code of the issue's lines, with a counter for identical
  matches in one file (Semgrep's key). Not SonarQube's issue key: it belongs to the server, which is disposable.
- Fix: the issue's message, the rule's URL, SonarQube's effort estimate ("5min"). Suppression, as for every check, in
  `"suppressions"`, never a `// NOSONAR` comment.

## The board

- **Checks table:** a `sonarqube` row like the others; the target names the languages analyzed, the lines of code,
  and what wasn't analyzed (C#).
- **A "Code quality" section after the open findings:** the measures (ratings, lines of code, duplication, cognitive
  complexity, technical debt, the most complex and most duplicated files), then the open quality findings in the same
  table and details layout as security. The open findings section and the severity tiles stay security only.
- Markdown and HTML reports both; `findings.json` gets the quality findings in a `quality` list of their own (so the
  scanboard-fix skill can tell them apart), and the measures; `findings.sarif` gets them too, as a separate run (the SonarQube tool,
  its own rules), so a SARIF viewer can filter them out.
- `QUALITY_CHECKS = ['sonarqube']` decides what the exit code, the tiles and the security section leave out: one list,
  so a second quality tool later is one entry.

## What else changes

- **Config:** `"sonarqube": { "exclusions": [...], "keepServer": false }` in `config.mts` and `scanboard.schema.json`;
  `sonarqube` in `ALL_CHECKS` but not in `DEFAULT_CHECKS`; `SCANNERS` gets `sonarqube`.
- **doctor**, only with `sonarqube` in `checks`: Docker running; the memory Docker can use (`docker info`), with a
  warning below 6 GB (the server and the scanner together peak at about 4 GiB, next to Semgrep and the image checks);
  the server's state, and whether it runs the pinned image; whether the images are there (first pull: 2.4 + 1.4 GB).
- **README:** the check in "Each check"; "What leaves your machine": nothing about the code (server and scanner local,
  telemetry and the update centre off), Docker Hub for the two images; "Requirements and licences": SonarQube
  Community Build and the scanner, LGPL-3.0, free for any code. The package description and keywords say "and code
  quality".
- **scanboard-fix skill:** a recipe for quality findings (read the rule, fix the code, re-run `scanboard sonarqube`).
- **Tests:** an `issues`, `measures` and `component_tree` response recorded from the spike's server in `test/samples/`;
  the converter, the severity mapping and the ID snapshot on them; the report's quality section; the exit code
  ignoring quality findings. The server lifecycle is tested with a fake `docker` on the PATH, as the other Docker
  checks are.

## Phases

| Phase                                                                                                                                                | Estimate   |
| ---------------------------------------------------------------------------------------------------------------------------------------------------- | ---------- |
| 1. ~~To confirm, on the spike's setup~~ done 2026-12-09: see "What phase 1 settled"                                                                  | half a day |
| 2. ~~`sonarqube.mts`: server lifecycle, token, scan, reading the API, `results.json`; `tool sonarqube`~~ done 2026-12-09: see "What phase 2 changed" | 1–2 days   |
| 3. ~~Converter, IDs, samples and tests~~ done 2026-12-09: see "What phase 3 changed"                                                                 | half a day |
| 4. ~~`run.mts` runner; Markdown and HTML quality section; exit code; `findings.json` and SARIF~~ done 2026-12-09: see "What phase 4 changed"         | 1 day      |
| 5. ~~Config and schema, doctor, README, CHANGELOG, skill recipe~~ done 2026-12-09: see "What phase 5 changed"                                        | half a day |
| 6. ~~Later, if .NET projects need it: C#~~ done 2026-12-09: see "What phase 6 changed"                                                               | 1–2 days   |
| 7. ~~Coverage from the tests' own report (LCOV, Cobertura)~~ done 2026-12-10: see "What phase 7 changed"                                             | half a day |
| 8. ~~SonarQube's security issues, as security findings~~ done 2026-12-10: see "What phase 8 changed"                                                 | 2 hours    |

**Phase 6, C#:** the SonarScanner for .NET (`dotnet-sonarscanner`) runs `begin`, then `dotnet build` of each dotnet
project, then `end`. On the host it needs the .NET SDK (already needed by the dotnet audit) and Java, or it runs in
an SDK container with the scanner and a JRE. It builds the project, which takes long and can fail where the audit
doesn't: its own step, its failure a `problem` for that project, as the audit's are.

**Done when** `scanboard sonarqube` on scanboard and on the `node-npm`, `mixed` and `php-composer` samples shows the
measures and the quality findings in both reports, with stable IDs across two runs; a suppression works on one;
`--fail-on note` ignores them; the server is left stopped; `pnpm verify` passes on the three platforms.

## Out of scope, and why

| Idea                                              | Why not                                                                                                                         |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| The SonarQube CLI, or SonarQube Cloud             | The Cloud receives the source code; against a local server the CLI adds nothing to the web API.                                 |
| SonarQube's security hotspots                     | Code to review, not issues: they'd flood the security board. Its security issues are read since phase 8.                        |
| Architecture rules (layers, allowed dependencies) | Not in Community Build. A separate, deterministic tool (dependency-cruiser for JS/TS) could do it: its own milestone if needed. |
| A quality gate deciding the exit code             | Quality debt isn't a reason to block a push the way an open vulnerability is. An opt-in `--fail-on-quality` if anyone asks.     |
| Branch and pull request analysis                  | Paid editions only, and scanboard compares runs itself.                                                                         |
