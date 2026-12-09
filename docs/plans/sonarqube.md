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

## Decisions

1. **Docker for both, a server shared by all repositories.** One container, `scanboard-sonarqube`, started when a scan
   needs it, its data in the volume `scanboard-sonarqube-data`; the scanner's analyzers in `scanboard-sonarqube-cache`
   (the naming of `scanboard-trivy-cache`). One SonarQube project per repository, keyed like `--tmp`'s folder:
   `<folder name>-<6 hex of its path>`.
2. **The server is disposable.** scanboard computes its own finding IDs and keeps its own history (`checks/`,
   `known.json`, the baseline), so nothing of value lives in SonarQube. When the image changes, the container and its
   data volume are recreated rather than upgraded.
3. **Reachable from this machine only.** The web port is published on `127.0.0.1` only, on a port Docker picks
   (`-p 127.0.0.1::9000`, read back with `docker port`): no clash with a SonarQube the user already runs on 9000. The
   scanner reaches the server on a Docker network of its own (`scanboard-sonarqube`), not through the host.
4. **Credentials never in a file.** On creation scanboard sets a random admin password and keeps it as a label of the
   container (anyone who can read it can already `docker exec` into the container). Each scan creates an analysis
   token, passes it to the scanner by name only (`-e SONAR_TOKEN`, as Semgrep's token), and revokes it at the end.
5. **Quality only.** scanboard reads issues that have a MAINTAINABILITY or RELIABILITY impact; their severity comes
   from those impacts only. Issues whose only impact is SECURITY, and security hotspots, are never read: Semgrep,
   CodeQL and gitleaks own security. The default "Sonar way" profiles stay as they are: no profile for scanboard to
   maintain on the server.
6. **The check is `sonarqube`** (named by its tool, as `semgrep` and `codeql` are), **opt-in**: not in the default
   `checks`, and `init` doesn't add it. Existing configs stay as they are. `scanboard sonarqube` runs it once without
   adding it.
7. **Quality doesn't decide the exit code.** `--fail-on` and `--baseline` count security findings only. Quality
   findings still get IDs, suppressions, and "new" and "fixed since the previous run", exactly like the others.
8. **Server stopped after the scan, if the scan started it.** It holds 2–3 GB of memory while it runs, and starting
   it again takes about 30 s. `"sonarqube": { "keepServer": true }` leaves it running for faster scans and for its web
   UI. If another repository's scan is using the server at that moment, it fails with "server stopped during the scan,
   run again" (rare, and said plainly).
9. **C# later**, as its own phase (below). Until then the check's target says, as CodeQL's does for PHP: "C# not
   analyzed: SonarQube needs a build for it".

## How a scan runs (`src/sonarqube.mts`, `scanboard tool sonarqube`)

1. Docker running, else exit 2 (the check shows "Docker is not running", as semgrep's does).
2. Server: pull `sonarqube:community` (as Semgrep's image, the local copy if offline). If the container doesn't exist,
   or runs another image, (re)create the container and its volume with telemetry off (`SONAR_TELEMETRY_ENABLE=false`)
   and the update centre off; then set the admin password. Start it if stopped; wait for `api/system/status` UP
   (timeout 3 min). A name conflict on `docker run` means another scan is creating it: wait for UP.
3. Token: a `GLOBAL_ANALYSIS_TOKEN` named for this run.
4. Scan: pull `sonarsource/sonar-scanner-cli`, run it on the repository mounted read-only, with the cache volume, the
   project key, `sonar.sources=.`, `sonar.exclusions` (`sonarqube.exclusions`, by default the dependency and build
   folders of the projects' types, as `codeql.pathsIgnore`, plus the data folder), the `areas.tests` folders as
   tests, and `sonar.qualitygate.wait=true`. The scanner's output goes to the check's log, as every tool's does.
5. Wait for the server to finish (`api/ce/task`), then read:
   - issues: `api/issues/search?components=<key>&impactSoftwareQualities=MAINTAINABILITY,RELIABILITY&statuses=OPEN,CONFIRMED`,
     paged (500 a page; the API stops at 10,000, more is said as "partial", not hidden);
   - measures: `api/measures/component` (lines of code, functions, complexity, cognitive complexity, duplicated lines
     %, duplicated blocks, technical debt and its ratio, the three ratings) and `api/measures/component_tree` (the ten
     files with the highest cognitive complexity, the ten with the most duplicated lines);
   - for the rules found: name, language and the URL of their description on rules.sonarsource.com.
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
- Markdown and HTML reports both; `findings.json` gets the quality findings with their check (so the scanboard-fix
  skill can tell them apart), and the measures; `findings.sarif` gets them too, as a separate run (the SonarQube tool,
  its own rules), so a SARIF viewer can filter them out.
- `QUALITY_CHECKS = ['sonarqube']` decides what the exit code, the tiles and the security section leave out: one list,
  so a second quality tool later is one entry.

## What else changes

- **Config:** `"sonarqube": { "exclusions": [...], "keepServer": false }` in `config.mts` and `scanboard.schema.json`;
  `sonarqube` in `ALL_CHECKS` but not in `DEFAULT_CHECKS`; `SCANNERS` gets `sonarqube`.
- **doctor**, only with `sonarqube` in `checks`: Docker running; the memory Docker can use (`docker info`), with a
  warning below 4 GB (the server and the scanner together, while CodeQL may run too); the server's state and version;
  whether the images are there (first pull: 2.4 + 1.4 GB).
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

| Phase                                                                                                | Estimate   |
| ---------------------------------------------------------------------------------------------------- | ---------- |
| 1. To confirm (below), on the spike's setup                                                          | half a day |
| 2. `sonarqube.mts`: server lifecycle, token, scan, reading the API, `results.json`; `tool sonarqube` | 1–2 days   |
| 3. Converter, IDs, samples and tests                                                                 | half a day |
| 4. `run.mts` runner; Markdown and HTML quality section; exit code; `findings.json` and SARIF         | 1 day      |
| 5. Config and schema, doctor, README, CHANGELOG, skill recipe                                        | half a day |
| 6. Later, if .NET projects need it: C#                                                               | 1–2 days   |

**To confirm, before phase 2:**

- Without `git blame` (`sonar.scm.disabled=true`, 6 s saved), does SonarQube still skip git-ignored files? If not,
  keep SCM on, or pass the exclusions from `git ls-files` ourselves.
- Does the H2 database survive an image upgrade, or must it be recreated (decision 2 assumes the latter; if it
  survives, a version change needs no new volume)?
- The peak memory of the server and the scanner while CodeQL and Semgrep run in parallel: if it's too much for a
  laptop, `sonarqube` waits for `codeql` as the image checks wait for `--build`.
- `sonar.qualitygate.wait`: does it replace polling `api/ce/task`, and does a failed quality gate change the scanner's
  exit code (which must not read as "SonarQube failed")?

**Phase 6, C#:** the SonarScanner for .NET (`dotnet-sonarscanner`) runs `begin`, then `dotnet build` of each dotnet
project, then `end`. On the host it needs the .NET SDK (already needed by the dotnet audit) and Java, or it runs in
an SDK container with the scanner and a JRE. It builds the project, which takes long and can fail where the audit
doesn't: its own step, its failure a `problem` for that project, as the audit's are.

**Done when** `scanboard sonarqube` on scanboard and on the `node-npm`, `mixed` and `php-composer` samples shows the
measures and the quality findings in both reports, with stable IDs across two runs; a suppression works on one;
`--fail-on note` ignores them; the server is left stopped; `pnpm verify` passes on the three platforms.

## Out of scope, and why

| Idea                                                        | Why not                                                                                                                         |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| The SonarQube CLI, or SonarQube Cloud                       | The Cloud receives the source code; against a local server the CLI adds nothing to the web API.                                 |
| SonarQube's security rules and hotspots                     | Without taint analysis (paid editions) they're patterns Semgrep and CodeQL cover; on scanboard they were 25 lines of noise.     |
| Architecture rules (layers, allowed dependencies)           | Not in Community Build. A separate, deterministic tool (dependency-cruiser for JS/TS) could do it: its own milestone if needed. |
| A quality gate deciding the exit code                       | Quality debt isn't a reason to block a push the way an open vulnerability is. An opt-in `--fail-on-quality` if anyone asks.     |
| Coverage (`sonar.javascript.lcov.reportPaths` and the like) | Needs the tests to run first; scanboard doesn't run a project's tests.                                                          |
| Branch and pull request analysis                            | Paid editions only, and scanboard compares runs itself.                                                                         |
