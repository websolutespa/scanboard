# Changelog

## Unreleased

### Security

- **`scanboard notify --issue` could comment an issue an outsider opened.** It took the first open issue whose text
  held its hidden marker, and anyone can open an issue in a public repository: one with the marker took the
  notifications (the digest went to that thread, not the team's), and enough of them hid the real issue past the 100
  scanboard reads. The issue is now labelled `scanboard` when opened and only a labelled one is commented, as GitHub
  drops the labels of whoever opens an issue without triage or write access. **An issue opened before isn't
  labelled:** label it `scanboard` to keep it, or the next run opens a new one. A token GitHub won't let set the label
  is told, not left opening an issue at each run.

### Changed

- **`sonarqube` downloads less:** Node.js' image (0.3 GB) and the scanner (60 MB) instead of a 1.4 GB image. The old one
  can go: `docker image ls sonarsource/sonar-scanner-cli`, then `docker image rm`. The first scan now needs to reach
  `binaries.sonarsource.com` (from this machine, not through Docker).

### Fixed

- **`init --schedule` wrote global.json's path into the workflow unquoted.** The path comes from the repository's
  folders: a `#` or a `: ` in a folder's name changed the generated workflow, and a line break could add a step of its
  own. The path is now a quoted YAML string, whatever the name holds. A workflow written before is left as it is:
  delete it and run `scanboard init --schedule` again if a folder's name has one of those characters.
- **`sonarqube` on arm64 Linux.** SonarSource's image of its scanner is amd64 only: on an arm64 Linux machine without
  emulation the scan ended with `exec format error`, while `doctor` said all was ready (on Apple silicon it ran
  emulated). scanboard now downloads SonarSource's own build of the same scanner (8.5.0) for Docker's architecture,
  once per repository into the data folder (about 60 MB, checked against a pinned SHA-256), and runs it in Node.js'
  official image, multi-arch and pinned by digest. Nothing to install or change.

## 0.11.1

A security fix for Windows, and Kubernetes and Helm images in `eol`. On Windows, a repository being scanned
could have scanboard run a program of its own: every earlier version is affected, so upgrade (Security, below). No
breaking change, no finding ID changed: the new findings have new IDs, but a project with Kubernetes manifests, Helm
charts or an image tag naming only a major version (`redis:6`) may get findings it didn't, and a `--fail-on` gate
may fail where it passed.

### Security

- **On Windows, a repository could have scanboard run a program of its own.** scanboard starts its tools by name
  (`git`, `docker`, `pnpm`, `cmd.exe`…) in the repository it scans, and Windows looks for a name in the working folder
  before `PATH`: a repository holding a `git.exe` or a `pnpm.cmd` at a folder scanboard works in had it run, with the
  user's rights, by just being scanned. scanboard now sets `NoDefaultCurrentDirectoryInExePath` when it starts, so
  Windows (and `cmd.exe`, in every process scanboard starts) takes programs from `PATH` only. Every earlier version
  on Windows is affected; Linux and macOS never look in the working folder. Scanning a repository you don't trust
  with an earlier version: set `NoDefaultCurrentDirectoryInExePath=1` in the environment first.

### Added

- **Kubernetes and Helm images, in `eol`.** After Dockerfiles and Compose files, the images a cluster runs: each
  `image:` of a Kubernetes manifest (a YAML document with `apiVersion` and `kind`), with its workload
  (`StatefulSet db`), and each image of a Helm chart's values files beside its `Chart.yaml` (`repository` and
  `tag`, with `registry`, or a whole reference). Bitnami's images (`bitnami/mongodb:5.0.24-debian-11-r1`), which
  charts use most, are their product, and the Debian their tag names. Not a chart's templates, an image templated or
  a tag left empty: their version is unknown until rendered. A development or test file or folder (`overlays/dev/`,
  `values-test.yaml`) is one step lower, for Compose files too (`docker/dev/compose.yaml`, not only
  `compose.dev.yaml`). The fix names the workload or the values' path and how to roll it out.

### Changed

- `report.html` looks more like `assessment.html`, and both carry scanboard's mark atop: the icon, inline (the pages
  stay one file, with no request), and the name.
- `report.html` has a theme switch beside the mark: Auto (the system's, as before), Light or Dark. CSS applies it,
  so it works without script; the page's own script remembers the choice (the browser's storage) for its reloads and
  the next reports, applied before the page draws. Printed, the report is light whatever the choice.
- The assessment's code quality section says why SonarQube's ratings can differ from the overall risk: they come from
  its own analysis of the code, without dependencies, images, secrets or the findings accepted in `scanboard.json`.
  When those accepted findings are what gives the security rating (SonarQube still counts them as open), it says how
  many: "Here the security rating D comes from 3 findings of high security impact accepted in scanboard.json". The
  section no longer opens by calling itself "not security risks" above a security rating.

### Fixed

- `iac` read a `Dockerfile.fixture`, a sample's stored copy that nothing builds, as a Dockerfile (Trivy takes any
  `Dockerfile.*`): `*.fixture` files are now skipped, as `eol` skips them. On this repository, the 4 findings of
  its samples' Dockerfiles are gone.
- `eol` skipped an image tag that names only a major version where the catalogue's lines are finer: `rabbitmq:3`,
  `mysql:5`, `php:7`, `tomcat:8`, `postgres:9`, `grafana/grafana:10` matched no line (3.13, 5.7, 7.4…), so a
  Dockerfile or Compose file running one past its end of life got no finding. Such a version is now judged as a range
  is: a finding only when every line it covers is past or near its end of life, as the tag may pull any of them
  (`redis:7` and `mongo:7` aren't: 7.2 and 7.0 are supported), naming the line whose end of life comes last
  (`mongo:6`: 6.0, ended 2025, not the rapid 6.3). New findings, with new IDs.
- The Markdown of `scanboard notify` (the job summary, the GitHub issue) left a title's or a location's backslashes,
  stars and tags as Markdown: a backslash before a pipe broke the table, `*x*` turned italic. They are now text. In
  `assessment.md`, code outside a table showed a backslash before each pipe (`a\|b`).
- The libraries scan (`audit`) read a file's size, then the file: a file replaced in between could get past the size
  limit. Both now come from one open file.

### Repository

- `pnpm pins` also moves the Node.js of the Dockerfile (now pinned to the patch, `node:26.15.1-alpine`, which a
  scanner can verify: Semgrep flagged `node:26-alpine` as maybe affected by Node's Brotli fix) and of the new
  `.nvmrc`, one version in the three places (a test fails when they differ): the newest release of the same major,
  once out two weeks and on Docker Hub. The Dockerfile has a `HEALTHCHECK`.

## 0.11.0

Compose files, checked: their settings in `iac`, their images in `eol`; and in `image`, what a rebuild on today's
base image would clear. No breaking change, no finding ID changed: the new findings have new IDs, but a project with
Compose files or an image may get findings it didn't, and a `--fail-on` gate may fail where it passed. `image` now
pulls the final stage's base image from its registry (in "What leaves your machine").

### Added

- **Compose files, in `iac`.** Trivy has no checks for them and Semgrep's need a `version:` key current files leave
  out, so a Compose file got no finding from any check. scanboard now ships nine Rego checks of its own
  (`rules/compose`), which the pinned Trivy runs, still with no network: a service that runs `privileged`
  (`SB-COMPOSE-0001`, high), mounts the Docker, Podman or containerd socket (`0002`, high), shares a namespace with
  the host (`0003`, high), turns off seccomp, AppArmor or SELinux labels (`0004`, medium), adds a capability that
  reaches the host (`0005`, high), has no `no-new-privileges` (`0006`, low), mounts a sensitive host
  path (`0007`, high: the root, `/etc`, `/proc`, the engine's state, `~/.ssh`…), or publishes on every interface
  of the host a database's, queue's, cache's or the engine API's port (`0008`, medium) or another one but HTTP and
  HTTPS (`0009`, low). A Compose file is any YAML file with a `services` map that isn't a Kubernetes
  manifest, whatever its name. Each finding is at the setting's line and links
  Docker's documentation; its ID is keyed on the setting's path (`services.web.privileged`). New IDs only: no
  existing `iac` finding changes. `pnpm e2e:iac` runs them on the `iac` sample, in CI on Linux.
- **Compose services' images, in `eol`.** `eol` read Dockerfiles' `FROM` only, so the PostgreSQL 13 or Redis 6.0
  a Compose file runs beside the app was never checked. Each `image:` of `compose.yaml`, `docker-compose.yml` and
  their variants is now a pin like a `FROM`: its product's release line and the OS its tag names. Not a service's
  with `build:` (its Dockerfile is read); a development or test Compose file's are one step lower. The fix names the
  service and says to pull. Images endoflife.date has no Docker identifier for are mapped: mongo, rabbitmq,
  Elasticsearch, Kibana, Logstash, Tomcat, HAProxy, Solr, InfluxDB, Keycloak, Grafana, Jenkins, Nextcloud, Redmine.
- **What a rebuild would clear, in `image`.** After Trivy's scan, each image is compared with today's release of its
  base: the final stage's `FROM` from the image's Dockerfile, pulled for the image's platform and scanned by the
  same pinned Trivy. Each finding's fix then says whether a rebuild clears it, today's base still has it, or a step of
  the Dockerfile installs it: OS packages by name, language packages by where they are (the npm a Node.js image
  ships is the base's, the app's `node_modules` aren't), and whether the advisory is still there by Trivy's report on
  today's base, so a tag that moved to a newer distribution release is judged on that release's fixes. While a
  rebuild clears any, a `note` finding at the `FROM` line says how many (`image/base-refresh`), with the IDs it
  clears; a base pinned by digest gets the digest to move. The assessment's key recommendations include it, ranked
  as the most urgent finding it clears, instead of each vulnerability it clears entirely. The target names today's
  base and its OS, or why it wasn't compared (`FROM scratch`, a failed pull…), and the findings then stay as they
  were. Image findings of language packages list every file they were found in (`package.paths`). New IDs only;
  the base's registry is in "What leaves your machine".

## 0.10.1

### Added

- **Front-end libraries no lockfile lists, in `audit`.** The jQuery copied into `wwwroot/lib`, the Bootstrap in a
  theme folder, the AngularJS a page loads from a CDN: a part of `audit` for the whole repository, reading the files
  git sees (`node_modules`, Yarn's `.yarn/` and `.pnp.*` excepted) against retire.js's signatures, downloaded from
  its repository and cached for a day, only when there's a script or a page to read. Each JavaScript file is
  recognised by its content, its SHA-1 or its name, each page's `<script src>` by the CDN URL. One `audit` finding per
  advisory of each copy, or of each CDN URL however many pages load it, with the version that clears them all; CVEs
  get KEV and EPSS. Every library recognised is in `libraries.json`; the signatures unreachable is this part's
  problem, in `audit`'s reason, and the projects' audits still count.
- **The install posture of node projects, in `audit`.** How each node project is set up against a malicious release
  of a real package, from its own files (no tool, no network, so it stays when the audit fails): every dependency's
  install scripts running (medium), no minimum release age where the package manager has one (low), dependencies from
  git or a tarball URL and registry packages without an integrity hash (medium), packages from a host the project
  doesn't configure as a registry (low); one step lower when only dev dependencies are concerned. Each an `audit`
  finding in the `config` area (`posture/…` rules), with the setting that fixes it, judged for the package manager's
  version the project declares, else the one that ran: a setting that version doesn't have is no finding (npm 12,
  pnpm 11, Yarn 4.15 and bun's defaults are known).
- **WordPress outside Composer: a `wordpress` project type.** A folder with `wp-includes/version.php`, or with plugins
  or themes in `wp-content/`, is a WordPress site. `eol` checks core's version from `wp-includes/version.php`, and
  also whether it's behind its line's latest release (`eol/wordpress/behind`, medium: WordPress gives every line from
  4.7 its security fixes only as that line's next release; core in Composer too). `audit` lists core, plugins,
  must-use plugins and themes from their headers, in its log, and reports them as not checked: there's no
  WordPress vulnerability feed yet, so its reason says so whatever else `audit` finds (with nothing else to audit, it's
  skipped). `sbom` writes the site's: core by its CPE, plugins and themes by slug. Nothing leaves the
  machine. Core's folders (`wp-admin`, `wp-includes`) hold no projects (core's bundled `composer.json` isn't one)
  and `audit`'s front-end libraries leave them out: the libraries WordPress bundles go with core's update.
- **`scanboard sbom --upload`: the SBOMs to Dependency-Track.** Each SBOM also sent to a Dependency-Track
  server of your own (4.11 or later, 5.x included), which checks them again against each new advisory without
  another scan: a portfolio of every project, dormant ones too. `"dependencyTrack": { "url", "tags", "parent" }` in
  `scanboard.json` says where, `DEPENDENCYTRACK_API_KEY` (environment, `.env.local` or `.env`, never the config)
  with which key. Each project is named after the repository's folder (with its type and folder when there are
  several), versioned by the git branch, the default branch marked as the latest, tagged `scanboard` and the
  configured tags, created if new, under `parent` when given. The setting, the key and a branch are checked before
  any SBOM is made; each upload is followed until the server has processed it; a refusal is said for that project,
  with why (exit 2, the SBOM still written). `doctor` asks the server's version and says where the key is set; it
  warns of plain http to any host but localhost. A row in "What leaves your machine".
- **Scheduled runs that tell what's new: `scanboard init --schedule` and `scanboard notify`.** A GitHub Actions
  workflow (`.github/workflows/scanboard-schedule.yml`) that runs `eol` and `audit` every 7 days
  (`SCANBOARD_EVERY_DAYS`, a repository variable), so a project nobody works on still learns of a runtime past its end
  of life or a new advisory. Not a gate: findings never fail it. `scanboard notify` tells the open findings new since
  the previous run, and a check that couldn't run: as Markdown on the output and in the job summary; with `--issue`,
  a GitHub issue opened, then commented while it's open; with `SCANBOARD_WEBHOOK_URL`, a Teams workflow, Slack or any
  webhook gets the counts, IDs and the run's link, never a title. The previous run is kept as an artifact for 90 days;
  a run that couldn't notify keeps nothing, so the next tells again. The workflow sets up only the tools the projects'
  audits need, its actions pinned to commit SHAs and scanboard to the version that wrote it. Rows in "What leaves your
  machine".
- **A licence policy, in `audit`.** `"licences": { "deny": ["GPL-*", "AGPL-*"], "packages": { … } }` in
  `scanboard.json`, for a client project that mustn't ship a copyleft dependency: each project's production
  dependencies get their licence from the lockfile (`package-lock.json`, `composer.lock`), else the installed
  package (`node_modules`, a `.venv`, the NuGet packages folder), else the npm registry or PyPI, cached for good.
  SPDX expressions are read as they are (`MIT OR GPL-3.0-only` passes); a denied licence is a `licence/denied`
  finding (high), one that can't be read is `licence/unknown` (low), never allowed; `packages` accepts named
  packages with why. Licence findings are kept apart as quality ones are: a Licences section in the report and the
  assessment, `licences` in findings.json, a SARIF run of their own, never in the exit code or the baseline.
  `doctor` shows the policy. A row in "What leaves your machine".

### Changed

- Reports, the assessment and SARIF name each check by what it does: "code pattern analysis" (Semgrep),
  "semantic data-flow analysis" (CodeQL), "secrets scan" (gitleaks), "code security & quality" (SonarQube); the
  tool's own name stays where a tool is meant (SARIF's `tool.driver.name`, the assessment's methodology).

- A repository with WordPress in it and no `"projects"` in `scanboard.json` now has a `wordpress` project, and its
  defaults: CodeQL skips `wp-admin`, `wp-includes` and the uploads (fewer findings from core's scripts), Semgrep adds
  `p/php`. A `scanboard.json` that lists `"projects"` doesn't gain it: `doctor` says so.

- The scanners' images: Trivy 0.77.0 (was 0.76.2) for `image` and `iac`, the same findings on this repository;
  SonarQube 26.12.0.136340's image as Docker rebuilt it (same version, a newer base image).

### Repository

- `pnpm pins` (`scripts/pins.mts`; VS Code tasks, and launch entries to debug it): the scanners' images pinned by
  digest in `src/` (Trivy, syft, Semgrep, SonarQube and its CLI scanner) and SonarScanner for .NET, checked against
  their releases. A release
  is ready when it's the highest out for two weeks, as Dependabot's cooldown, and the project's second registry gives
  the same digest as Docker Hub; the pinned tag pointing elsewhere is an alarm (Docker's rebuilds of its official
  images excepted). `--write` moves the ready ones in the sources and the README, then runs `pnpm verify`. A test
  keeps the README's image examples on the pinned versions.

## 0.10.0

**Breaking:** `scout` and `trivy` are one check, `image`, with new finding IDs: a `scanboard.json` that lists either
in `"checks"` must list `"image"` instead, and suppressions and a baseline written for `scout-…` or `trivy-…` IDs
must be written again (below, under Changed).

### Added

- **Escalations: what waits for a person stays on the board.** `"escalations"` in `scanboard.json` records a finding
  only a person can resolve: the `action`, the `owner` (optional) and `since`. The finding stays open (or
  suppressed) and still counts; the reports mark it "escalated" with the action in its details and list every one in an
  Escalated section, the terminal's summary counts them, `findings.json` gives the finding its `escalation` (and
  `escalationProblems`, for entries whose finding is gone or invalid ones), the assessment has a new section 3.3,
  "Waiting for a person" (accepted risks are now 3.4, resolved 3.5), and `assessment.cdx.json` puts the action in the
  vulnerability's analysis. The report's "Suppression file problems" is now "Problems in scanboard.json", for both
  lists. A key to rotate no longer lives only in the summary of the session that found it.
- **scanboard-fix: `plan`, reachability, escalations recorded.** `/scanboard-fix plan` stops at the triage table
  (decision, why, evidence, the planned change), with no branch, edit, commit or re-run. Dependency findings get
  reachability as triage evidence: whether the package (or the direct dependency that pulls it in) is imported by the
  project's code, and the vulnerable function called when the advisory names one; it ranks the work and backs a
  suppression's reason, never closes a finding alone. Escalations are written to `"escalations"` and committed
  (`Escalates:`), and the skill leaves an already escalated finding escalated unless what blocked it changed.

- **Known to be exploited: KEV and EPSS.** A severity says what an attack could do, not whether anyone attacks.
  `audit` and `image` now add to each vulnerability its CVEs (`cve` in `findings.json`) and, for them:
  `kev`, when it's in CISA's Known Exploited Vulnerabilities catalogue (the CVE, the day it was listed, whether
  ransomware campaigns use it), and `epss`, FIRST's probability that it's exploited in the next 30 days, with its
  percentile. A listed finding is marked "exploited" in `report.html` (with a banner and a filter), 🔥 in `report.md`,
  and in the terminal's summary; both are in each finding's details, in `findings.sarif` (the result's properties) and
  in `assessment.cdx.json` (properties, and a GHSA's CVEs as its references). `scanboard assessment` counts the
  exploited ones in the executive summary, marks them in its tables, says which CVE and since when in each
  vulnerability's details, and explains both in the risk appendix. The scanboard-fix skill fixes them first and
  doesn't suppress one as unlikely.
- **`--fail-on exploited`:** exit 1 only for the open findings known to be exploited (in KEV), whatever their
  severity: a pre-push hook or a CI job that stops for what is being attacked, not for the backlog. With a severity
  and a comma (`--fail-on high,exploited`), for either. `--baseline` still leaves out what it has. When a check
  couldn't read KEV as it ran (the catalogue unreachable with no cached copy, OSV not answering for a GHSA, a result
  from an earlier version), it can't tell whether its vulnerabilities count: it says so and exits 2 rather than pass;
  running the check again settles it. A check's result, and its entry in `findings.json`, has `kevChecked`: whether
  KEV was asked about each of its vulnerabilities. A GHSA whose CVEs OSV couldn't give is now named in the check's
  target ("the CVEs of 1 advisory not read").
- **GitHub Actions workflows.** What runs in CI has the repository's secrets and publishes its releases. A
  repository with workflows (a `.yml` or `.yaml` file in `.github/workflows`) now gets, with no setting:
  Semgrep's `p/github-actions` among its default rulesets, and CodeQL's `actions` language beside the projects'
  (`security-extended`: code injection from untrusted input, untrusted checkouts in privileged workflows, missing
  `permissions`…; also `scanboard tool codeql --language actions`). A PHP-only repository with workflows now has
  something for CodeQL to analyze, so `init` keeps `codeql` in its `checks`. When the workflows can't be analyzed
  (on Windows their extractor is a PowerShell script the execution policy can stop), the other languages' results
  count and the check says so: a partial result, not an error. `semgrep.configs` set in `scanboard.json` is left
  as written: add `p/github-actions` to it by hand.
- **Where they come from.** Both catalogues are downloaded whole, so nothing about the project leaves the machine (KEV
  about 2 MB from cisa.gov, or its copy in CISA's GitHub repository; EPSS about 3 MB), only when a check found a
  vulnerability with a CVE, and cached for a day in `<dataDir>/security/` (`kev.json`, `epss.csv.gz`). Offline, an
  older copy is used and the check's target says so; without one, the findings go without. npm, yarn 4 and bun report
  advisories without their CVE: OSV is asked for it by the GHSA alone, as it already is for the severities of Python,
  .NET and PHP advisories (new in "What leaves your machine": advisory IDs for node projects and image packages too).
  A check's result has what was known when it ran: run `audit` (and `image`) again to get them on findings
  from an earlier version.
- **Infrastructure as code: the `iac` check.** `trivy config` on the repository, from the Trivy image the image check
  pins by digest: misconfigurations in Dockerfiles, Kubernetes manifests, Helm charts, Terraform (and plans),
  CloudFormation, Azure ARM templates and Ansible (a container running as root or privileged, a bucket open to the
  public, a security group open to the internet, a Dockerfile without `USER`). The container has no network and the
  sources read-only: its checks are the ones built into the image, so nothing leaves the machine and the same image
  gives the same findings. It reads the files git sees and takes seconds. Findings are in the `config` area
  (`tests` under the test folders) and in OWASP's `A02:2025` (Security Misconfiguration); the report is `iac.json`;
  `scanboard iac` runs it alone. It's a default check: a `scanboard.json` without `"checks"` runs it, one that
  lists its checks keeps them (add `"iac"`; `doctor` says so, and `init` writes it). Semgrep's `p/dockerfile`
  reads the Dockerfiles too, so a missing `USER` can be reported by both, each with its own ID.

### Changed

- **scanboard-fix loads less.** The dependency recipes per ecosystem (pnpm, npm, yarn and bun; PyPI; NuGet; Composer)
  and the code quality ones moved from SKILL.md to reference files the skill reads only for the findings it has, with
  how to tell whether a package is imported in each ecosystem. `scanboard init --skill` copies the whole folder.

- **One image check: `image` runs Docker Scout and Trivy, both, at the same time.** They were two checks a project
  chose between (`scout`, or `trivy` without the Scout plugin or a Docker account), and the two find different
  things: Scout what upstream has fixed, Trivy what the image's distribution has a record of (on a Debian image, each
  reported vulnerabilities the other didn't). Their findings are one list: the same CVE in the same package is one
  finding whichever found it, with an ID that doesn't depend on which ran (`image-…`, from the CVE and the package URL
  without its qualifiers). Trivy now names an OS package by its source package, as Scout does: OpenSSL's CVE is one
  finding in `openssl`, its details naming `libssl3` and `libcrypto3` (it was one per binary package: on a Debian
  image, Trivy's 266 findings and Scout's 71 are 139). Found by both, a finding has Trivy's title and link, the
  distribution's severity and fixed version for an OS package, the higher severity and the lower fixed version for
  the rest; its details say which scanner found it.
  - Scout runs when its plugin is installed. Without it, Trivy runs alone and the result is partial, saying why, so
    what only Scout finds isn't counted as fixed; `doctor` notes it. The new setting `"imageScanners"` (default
    `["scout", "trivy"]`) leaves one out on purpose: `["trivy"]` for a team that doesn't want the image's package
    list sent to Docker. One scanner failing leaves the other's findings and the reason; both failing is an error.
  - **Migrating:** in `"checks"`, `"scout"` or `"trivy"` becomes `"image"` (scanboard says so, and
    `scanboard scout` points to `scanboard image`); a project that listed `trivy` to keep Scout out adds
    `"imageScanners": ["trivy"]`. Suppressions and a baseline written for `scout-…` or `trivy-…` IDs match nothing
    now: the report lists them as unused; suppress the `image-…` findings again. `init` no longer asks Docker
    whether Scout is installed, and its VS Code entry is `security:image`. The old `checks/scout.json` and
    `checks/trivy.json` in the data folder are no longer read.
- **A scan writes the assessment too.** `scanboard` (all the checks or some) and `scanboard --report-only` now end by
  writing `assessment.html`, `assessment.md` and `assessment.cdx.json` from the `findings.json` they just wrote:
  it took a `scanboard assessment` after each scan, and the document was the previous scan's until then. The summary
  lists them, and `--open` opens `assessment.html` too, in a tab next to `report.html`. `scanboard assessment`
  stays, to write the document again and to open it alone (`--open`). An assessment that can't be written is exit 2,
  as for the reports.
- **Findings in `.github/` are in the `config` area** also in a repository whose root is a python, dotnet or php
  project, where everything outside the tests and scripts was `app`. A finding's ID doesn't change.
- **The order of the board** is now: severity, then known to be exploited, then area, then EPSS, then score (it was
  severity, area, score): `findings.json`'s order too, which the scanboard-fix skill follows. Severities, finding IDs
  and the exit code are unchanged.
- **Semgrep's image is pinned by digest** (`semgrep/semgrep:1.188.0@sha256:…`), as Trivy's, syft's and SonarQube's
  are: it was the latest, pulled at each run, into a container that has the sources mounted and the network on. It's
  pulled once; a scan with the image there no longer asks Docker Hub. When it's missing and can't be pulled, the check
  fails (exit 3 from `scanboard tool semgrep`) where it used to try whatever `semgrep/semgrep` was on the machine. The
  rulesets still come from the registry at each run. The first step of its log is "Image …", no longer "Pull …".

### Fixed

- Versions with Alpine's revisions compared as numbers: `1.2.5-r12` is above `1.2.5-r9` (it compared as text, so
  a fixed version in the next ten revisions could be missed, and Trivy's findings went without one).
- `scanboard --help` said the default checks leave out `sonarqube`: it's been a default since 0.9.1.

### Repository

- `verify.yml` also runs every Monday: the audit end to end meets what changed upstream (a registry's answer, a
  package manager's output) before a user does.
- Dependabot (`.github/dependabot.yml`) proposes the updates of the dev dependencies, the Actions' pinned commits and
  the Dockerfile's base image: weekly, grouped, each release two weeks after it came out.
- `SECURITY.md`: how to report a vulnerability in scanboard, and what counts as one.

## 0.9.4

### Added

- **Several images.** `image` takes a list, each image with its own `name` and, as for one, its `context`,
  `dockerfile` and `buildArgs`: a repository with an image per app (a Next.js front end and a .NET API, each with its
  Dockerfile) has them all scanned. Nothing finds them: scanboard reads the images listed. `--build` builds them one
  after the other (`logs/build.log`, then `build-<name>.log`); Scout or Trivy and the image secret scan read each.
  The same CVE in the same package of two images is one finding whose location names both, with the ID it had, as an
  advisory in two projects is. An image not built is left out, which the check's target says; none built, the check
  is skipped as before. `scout.sarif` holds a run per image (`properties.image`), and `trivy.json` the list of
  Trivy's reports when there are several. `--image` can be repeated, for `scanboard` and `scanboard tool gitleaks`;
  with `--build` it still takes one, for a config with one image. `doctor` has a line per image. The assessment's
  scope lists every image scanned.
- **The image secret scan, per image.** The first image is exported to `image.tar` as before, so its findings keep
  their IDs, the others to `image-<name>.tar`; gitleaks' raw reports are `image.json` and `image-<name>.json`.
  `scanboard tool gitleaks image` checks that every image is there before scanning anything (exit 2 otherwise).

### Fixed

- **eol reads a node project's workspace packages.** Frameworks were read from the root `package.json` only, which
  in a monorepo holds the tooling: Next.js in `apps/web/package.json` was never checked. Now each workspace package
  (`workspaces` in package.json, `packages` in pnpm-workspace.yaml, `!` patterns left out) is read like the root, at
  the version the lockfile has for it: npm's copy under the package's folder, else the hoisted one; pnpm's importer.
  A package past its end of life is a finding at its line in that package.json.

### Changed

- `gitleaks/results.json` names the image on each image scan (`scans[].image`), no longer at the top.

## 0.9.3

### Added

- **Re-run one check from `report.html`.** Under each check's last run in the checks table, "Copy re-run command"
  copies `npx -y @websolutespa/scanboard@latest <check>`, the latest scanboard whatever ran the report: paste it in a
  terminal in the repository and reload the page, which then follows the run. Not shown while the check runs.
- **`/scanboard-fix` takes checks to skip and instructions in words.** `-secrets` or `skip secrets` (a check by its
  tool's name too: `skip gitleaks`) leaves a check out, and `/scanboard-fix critical -secrets` combines it with a
  severity; words such as `resolve only critical` or `don't touch the Dockerfile` narrow the work. Arguments never
  relax the skill's hard rules, and the summary counts what they left out, still listing a secret to rotate.

### Fixed

- **An advisory with several vulnerable ranges of a package is one finding with all of them**
  ([#1](https://github.com/websolutespa/scanboard/issues/1)). The registry reports such a GHSA as one entry per range
  (cross-spawn's `<6.0.6` and `>=7.0.0 <7.0.5`), and every audit kept only the first: pnpm, yarn 1–3, yarn 4 and bun
  lost the other range's installed versions (a vulnerable copy hidden, then shown once the first was fixed, under the
  same ID), npm its range. The finding now lists every installed version, path and range, takes the most severe, and
  counts as production when one range reaches production. Its ID is unchanged, so suppressions still match. Its fix
  is per range, so each copy stays on its major version: "6.0.6 or later for 6.0.5 (via npm-run-all), 7.0.5 or later
  for 7.0.3 (via cross-env)", `package.fixedIn` one version per range (`6.0.6, 7.0.5`); and when the dependents have
  no fixed release, an override per range: pnpm's `"cross-spawn@<6.0.6": "^6.0.6"` (as `pnpm audit --fix` writes
  them), npm's under each dependent, yarn's per range a dependent asks for; with bun, whose overrides set one version
  for every copy, a single one only if every dependent works with it.
- **pnpm 10's dependency paths.** pnpm 10 writes them without spaces (`.>npm-run-all>cross-spawn`), so `package.via`
  was always empty and a direct dependency was advised to "upgrade the dependency that pulls it in ()". `via` now
  lists the direct dependencies that pull the package in (not the package itself, as with npm, yarn 4 and bun), and a
  package that is also a direct dependency is told to upgrade itself as well.

## 0.9.2

### Added

- **`scanboard assessment`: a vulnerability assessment report for stakeholders.** From the last results
  (`findings.json`), `assessment.html` (one A4 page to print or save as PDF) and `assessment.md`, laid out as the
  OWASP Web Security Testing Guide suggests: introduction (document control, scope, limitations, timeline,
  disclaimer), executive summary (the overall risk, counts, the most urgent recommendations), the findings grouped
  into vulnerabilities (a component and its advisories, a rule and its places) with risk, OWASP Top 10:2025 category,
  CWE, remediation and each scanboard ID, the accepted risks and what was resolved, code quality, and appendices
  (methodology, risk scale, OWASP coverage, files). All generated: nothing to write by hand.
- **The assessment as a CycloneDX VDR.** With the report, `assessment.cdx.json`: the vulnerable components
  (dependencies, image packages, end-of-life packages) by package URL, and each finding as a CycloneDX 1.6
  vulnerability (advisory, rating, CWEs, recommendation, affected version), its analysis VEX-style: open findings in
  triage, accepted risks `will_not_fix` with the suppression's reason. Docker Scout's and Trivy's findings keep the
  package URL the tool gave (`package.purl` in `findings.json`).
- **CWE and OWASP Top 10:2025 on findings.** A finding has the weaknesses its tool names (`cwe`: CodeQL, Semgrep, the
  npm, pnpm, yarn and bun audits, OSV for Python, .NET and PHP, Trivy; `CWE-798` for a leaked secret, `CWE-1104` for
  an end-of-life or abandoned component), and `findings.json` gives each security finding its OWASP Top 10:2025
  category (`owasp`). SARIF rules are tagged with both. SonarQube and Docker Scout name no CWE yet.

## 0.9.1

### Changed

- **`sonarqube` is a default check.** A plain `scanboard` runs it with the others, and `init` writes its VS Code
  entry (`security:sonarqube`). It needs Docker with 4 GB or more (6 GB is better: `doctor` says), and its first scan
  pulls 3.8 GB of images. A `scanboard.json` that lists its `checks` keeps them: add `"sonarqube"` there. To leave
  SonarQube out, list `checks` without it.

## 0.9.0

### Added

- **`sonarqube`: code quality, opt-in.** A local SonarQube Community Build server and its scanner, both in Docker
  from images pinned by digest, read every issue of the files git sees: reliability, maintainability and security.
  Security issues are security findings, like Semgrep's and CodeQL's: SonarQube finds many that they don't. Security
  hotspots aren't read, because they're code to review, not issues. Not in the default `checks`, and `init`
  doesn't add it: add it to `checks`, or run `scanboard sonarqube` once. The server, `scanboard-sonarqube`, is shared
  by every repository, reachable from this machine only, and stopped after each scan unless `sonarqube.keepServer`
  is on; `sonarqube.exclusions` leaves tracked files out. Nothing about the code leaves the machine.
- **C# and VB.NET, by building the dotnet projects.** In a repository with dotnet projects, SonarScanner for .NET
  (installed by scanboard at a pinned version into the data folder, from nuget.org) builds each of them in a copy of
  the files git sees, made in the data folder, and analyzes the other files with them: one analysis, with the
  project's own SDK and NuGet feeds, and nothing written into the repository. A project that doesn't build, or a
  machine without the .NET SDK, is said in the target, and the rest is still analyzed.
- **A Code quality section** in both reports: the ratings (maintainability, reliability, security), lines of code by language, complexity, duplication and
  technical debt, the most complex and most duplicated files, then the quality findings, filtered in the HTML report
  as the security ones are. They have IDs, suppressions, new and fixed like any finding, but **never decide the exit
  code** (SonarQube's security issues do, with the security findings): `--fail-on` and `--baseline` leave them out, the baseline doesn't keep them, the severity tiles and "Open
  findings" count security only. `findings.json` has them in a `quality` list (`open` stays security), the
  measures in the check's `checks` entry; `findings.sarif` in a SonarQube run of its own, rules tagged `quality`.
- **Coverage, from the tests' own report.** `sonarqube.coverage` (default: each project's `coverage/lcov.info`)
  reads LCOV or Cobertura XML, so JavaScript, TypeScript, Python and C# are covered alike. The reports are merged
  into SonarQube's generic coverage format, with paths SonarQube can resolve and only the files git sees. scanboard
  doesn't run the tests. The Coverage measure says where it comes from and how many of its
  files changed since it was written, or why there is none ("not imported", never SonarQube's 0%).
- **`scanboard tool sonarqube`**: the scan on its own; `--open` opens SonarQube's UI on the project, `--stop` stops the
  server, `--keep-server` keeps it this once.
- **`doctor`, with `sonarqube` in `checks`:** the memory Docker can use (a warning below 4 GB, a note below 6), the
  server's state and whether it runs the pinned SonarQube, and the images still to pull (2.4 and 1.4 GB).
- **scanboard-fix:** `/scanboard-fix quality` (or `sonarqube`) works through the quality findings, with a recipe for
  them; without it, the skill stays on the security findings.

- **The HTML report groups findings by rule.** The findings of one check's rule (83 `generic-api-key` leaks, 9 of
  SonarQube's S6444) are one entry, with the highest severity, how many and in how many files; the findings inside it
  as before, filtered the same way. One button copies all their IDs, another their suppression entries. A "Group by
  rule" checkbox, on by default and kept in the URL, shows the flat list. A finding alone with its rule stays as it
  was; the Markdown report and findings.json are unchanged.

- **The HTML report prints.** Light colors whatever the screen's theme; the filters, buttons and other tabs left
  out; every group open, its findings one line each under its heading; no table cut at the page's edge. The filters
  still apply: a page filtered to high severity prints high only.

- **CodeQL's code quality.** Each language also runs its `code-quality` suite (maintainability and reliability
  queries, none in common with `security-extended`): its findings are quality findings, in the Code quality section
  and a SARIF run of CodeQL's own, never counted for the exit code. On by default, since `sonarqube` is opt-in;
  `"codeql": { "quality": false }` turns it off. A finding's side is now its own (`quality` in findings.json),
  not its check's: results saved before this show SonarQube's quality findings as security ones until `sonarqube`
  runs again.

### Changed

- **CodeQL reads the files git sees.** What git ignores (build output, `coverage/`, logs) is added to CodeQL's
  `paths-ignore`, as it already was left out of the fingerprint: findings in generated files are gone, and the run
  lists what it skipped.

## 0.8.0

### Changed (breaking)

- **One file: `scanboard.json`,** the settings and, in its `suppressions` list, the findings accepted on purpose, in
  place of `scanboard.config.json` and `scanboard.suppressions.json`. scanboard adds one file to a repository, with
  one `$schema` (`scanboard.schema.json`, replacing `config.schema.json` and `suppressions.schema.json`). `init` writes
  `"suppressions": []` last, the part that grows; in an existing `scanboard.json` it adds nothing, the list being
  optional. An entry's own problems (no reason, a bad ID) are still listed in the report without stopping the scan;
  a `suppressions` that isn't a list of entries stops it, as any setting would.
  To upgrade: move the settings and the `suppressions` list into `scanboard.json` and delete the two old files, which
  are no longer read.
- **The report can't be written** (a folder in the way, no permission): exit 2 with the reason, as an unreadable
  suppressions file did before.

## 0.7.0

### Added

- **`gitleaks.allowlists`: `files` (globs) and `rules`.** `files` takes globs where only `*` and `**` are special, so
  a bundler's chunk name such as `[root-of-the-server]__*` is written as it is; each matches from any folder, the
  image's included. `rules` limits an entry to the gitleaks rules named (gitleaks' `targetRules`): a false positive of
  `generic-api-key` in the build output is skipped while own secrets are still searched there. `paths` (regular
  expressions) is now optional, one of the two required.
- **`doctor` checks each file's `$schema`.** With scanboard installed in the project, `scanboard.config.json` and
  `scanboard.suppressions.json` should read the schema from `node_modules`, which follows every update; `doctor`
  notes a pinned unpkg URL left from an `init` run before the dev dependency was added, a pin to another version
  when scanboard isn't installed there, and a missing `$schema`, each with the line to use. A note: it doesn't change
  the exit code. A `$schema` scanboard didn't write is left alone.
- **`--data-dir <folder>`: all output anywhere, the project untouched.** Every command but `init` takes it, anywhere
  on the line, relative to where scanboard starts; `SCANBOARD_DATA_DIR` sets it from the environment. Outside the
  project nothing needs git-ignoring, and with no `init` (every setting has a default) a scan changes nothing in the
  project: `doctor` says so in place of the git-ignore check, and the tree secret scan and CodeQL have no data folder
  to skip. Inside the project it works as `dataDir` does. Without it, nothing changes.
- **`--tmp`: the same, in the temporary folder,** without a path to type: `scanboard/<project folder name>-<6 hex>`
  in `%TEMP%` on Windows, `$TMPDIR` or `/tmp` elsewhere, written the same in every shell (`scanboard doctor --tmp`,
  `scanboard --tmp --open`). The project folder is the repository's root, so a run from a subfolder uses the same one;
  the 6 hex digits come from its full path, so two projects with the same folder name don't share one.
- **An icon:** websolute's cyan disc with a shield holding a board's bars. The HTML report shows it as its favicon
  (inline: the report's CSP now allows `data:` images, nothing from the network); the README opens with it, and
  `docs/social-preview.png` is the repository's GitHub social preview.
- **`--version` (`-v`) anywhere on the line,** not only first (`scanboard audit -v`), and in the help and the README;
  `doctor`'s first line is scanboard's own version, for output passed on.

### Changed

- **The project's `gitleaks.allowlists` apply to the image scan too,** not only the working tree: a false positive
  in the build output is the same one in the image.
- **The default image is `<folder>:latest`,** the tag a plain `docker build -t <folder> .` gives, in place of the
  unusual `<folder>:local`: Scout, Trivy and the image secret scan read it, `--build` tags it. A project with only a
  `<folder>:local` (built by an earlier scanboard) keeps being scanned on that one until `<folder>:latest` exists;
  then `docker rmi <folder>:local` frees the space. `image.name` still overrides both. Finding IDs don't depend on
  the image name: suppressions and baselines carry over.
- **The working-tree secret scan skips Next.js's dev server and build caches** (`.next/dev`, `.next/cache`,
  `.next/trace`). They hold the env values the app read, as a cache does: dozens of critical "own secret" findings
  per project, on the same disk as the env files, rebuilt at will and never deployed. What ships (`.next/server`,
  `.next/standalone`, which copies the root `.env*` files) is still scanned, and the image scan sees a cache shipped
  by mistake.
- **A committed or shipped own secret says how it closes:** put the rotated key in its env file, and the next run no
  longer finds the old value; rewriting the history isn't needed once the old key is revoked.
- **`eol` skips `Dockerfile.fixture`,** a sample's stored copy that nothing builds; other `Dockerfile.<variant>` names
  are still read.
- **Samples with a Dockerfile, for the image checks:** `node-npm` on an end-of-life Node.js, running as root, with a
  right `.dockerignore`; `mixed` without one, so `.env.local` and `.git` ship in its image with the key.

### Fixed

- **Scout findings name the package each result is about.** A CVE found in several packages (qs's in qs and
  express, glob's in npm's copy and pnpm's) was reported once per place, every time under the first package of the
  rule, with that package's affected range and fixed version: two findings with one ID, and a fix such as "upgrade
  express to 6.7.3". Each result's own package, range, fixed version and score now come from its message; copies of
  the same package are merged into one finding, their paths in its details. A finding whose package was named right
  keeps its ID; the others get the ID of their own package.
- **The working-tree secret scan skips its folders on Windows too.** The patterns for the data folder, and for
  `vendor/`, `bin/` and `obj/` under php and dotnet projects in subfolders, matched only a `/` after the folder: with
  gitleaks' backslash paths those folders were scanned after all.
- **The Semgrep token is read as dotenv reads it, and `doctor` agrees with the check.** A quoted value followed by a
  comment (`SEMGREP_APP_TOKEN="…" # mine`) kept its quotes, a `#` inside quotes cut the value, and an empty
  `SEMGREP_APP_TOKEN=` took the next line as the token; `doctor` counted an empty or quoted-empty value as set.
- **CodeQL reuses the JavaScript database when the data folder isn't git-ignored.** Its own output (the lock, the
  database, the SARIF) counted among the sources, so every run found them changed and rebuilt.
- **Semgrep exiting without results is a failure (exit 3),** not a crash that read as findings (exit 1).
- **`--save-baseline` with no complete result writes no baseline,** where it wrote an empty one that a later
  `--baseline` took as real ("not in the baseline of …" in place of "No baseline yet").
- **A scanner's results are this run's, whatever the clock.** The secret scan, Semgrep and CodeQL took a results
  file written up to a second before they started as their own: one left by a run that had just ended passed for
  the new one's when that wrote none. Their old results are now removed before the scan starts. A scanner that can't
  be started says so ("didn't start: …"), not "exited with null".
- **`init` keeps a CRLF `package.json` CRLF,** where adding the script ended it in `\r\r\n`; the secret scan says "no
  env file" rather than an empty list, and "? commits" outside a repository.

## 0.6.0

### Added

- **README: what scanboard doesn't find.** Broken authorization, tenant isolation, business logic, authentication
  design, AI features, what isn't in the repository, and each tool's blind spots; what covers them, and the deep
  audits (Claude Security, Cloudflare's security-audit skill) to run on purpose, with why they aren't checks.
- **`scanboard sbom`: a CycloneDX 1.6 SBOM of each project's production dependencies,** from its lockfile, in
  `<dataDir>/sbom/` (or `--out`). Node, Python and PHP through syft, from its image pinned by digest, with only the
  lockfile's cataloger and no network; .NET from `dotnet list package --include-transitive`, test projects left out.
  Dev dependencies out everywhere, with what only they pull in (from the node lockfiles' graphs: syft keeps those
  for pnpm, yarn and bun; for Python by uv's production export, Pipfile.lock's default section or the non-dev
  requirements files). Each names the project as its subject and starts the dependency graph at its direct
  dependencies. Checked with the CycloneDX CLI against the 1.6 schema.
- **yarn and bun projects.** `audit` runs the package manager the lockfile belongs to: for `yarn.lock` the yarn the
  project uses (yarn 1's `yarn audit`, yarn 2 or later's `yarn npm audit --all --recursive`; corepack picks the
  version its `packageManager` names), for `bun.lock` `bun audit` (bun 1.2.15 or later). Each runs twice, all
  dependencies then production ones only, from the lockfile alone. They ask the npm registry, as npm and pnpm do: the
  same advisory on the same package gets the same finding ID with any of the four. The fixes name the direct
  dependency that pulls a package in (from the lockfile), and `resolutions` (yarn) or `overrides` (bun) as the last
  resort. `doctor` shows each yarn project's version (and a yarn 1 facing a yarn 4 lockfile) and bun's; `init` writes
  `yarn security` or `bun run security`. `node-yarn`, `node-yarn-berry` and `node-bun` samples, in the audit end to
  end on Linux and Windows.
- **`trivy`: the image check without Docker Scout.** Trivy finds the CVEs in the image's OS packages and in the
  language packages it ships, free and without a Docker account: a project lists `trivy` instead of `scout` in
  `checks` (not in the defaults: both would report the same CVEs twice, and `doctor` says so). It runs from its
  official image pinned by digest (`aquasec/trivy:0.76.2@sha256:…`), on a `docker save` export of the image (no
  Docker socket in a container), with telemetry and the version check off; its database is cached in the Docker
  volume `scanboard-trivy-cache`, shared by every repository. One finding per advisory and package version, the files
  it was found in, the lowest fixed version above the installed one, and a fix that tells the npm bundled in a
  Node.js base image from the app's packages. The target names the OS and says when it's past its end of life.
  `init` chooses `trivy` when there's a Dockerfile but no Scout plugin; `doctor` shows Trivy's version and its
  database.
- **`eol`: runtimes, frameworks and base images past their end of life,** a new check, against endoflife.date's
  catalogue. Runtimes (`.nvmrc`, `engines.node`, `.python-version`, `requires-python`, `TargetFramework`,
  `require.php`…), the frameworks among each project's direct dependencies at their locked version (Next.js, Angular,
  Laravel, Symfony, Drupal, Django, Umbraco and the rest the catalogue knows), and each Dockerfile's `FROM`, with the
  OS release its tag names. Past the end `high`, within 90 days `low`, one step lower for dev, test and build-stage
  ones; a range only when everything it allows has ended. The catalogue is downloaded whole and cached 7 days:
  nothing about the project is sent. In the default checks; a config that lists `checks` keeps its list (`doctor`
  notes that `eol` isn't in it).
- **PHP projects (Composer).** A new project type, `php`: a folder with `composer.json`. `audit` runs
  `composer audit --locked` (from `composer.lock`, no `vendor/` needed, Composer's plugins off); the lockfile tells
  dev packages from the others and gives the locked versions, and the fix names the version from the advisory's
  constraints, with `composer update <pkg> --with-dependencies` or what pulls the package in. Advisories without a
  GHSA are identified by their CVE, and OSV rates those Composer doesn't. Abandoned packages are `note` findings with
  their suggested replacement. Semgrep adds `p/php`; gitleaks skips the php projects' `vendor/` and PHP's runtime in
  an image. CodeQL has no PHP: the check says so, and `init` leaves `codeql` out of a PHP-only repository's checks.
  `doctor` checks Composer (2.6 or later) and each php project's `composer.lock`. A `php-composer` sample, in the
  audit end to end on Linux and Windows.

## 0.5.0

### Added

- **New and fixed since the previous run.** Each check compares its findings with its own previous run
  (`checks/<check>.known.json`; the first run after upgrading compares with the last 0.4.0 result). The reports mark
  new findings (🆕 in Markdown; a badge and a "Previous run" filter in the HTML), the checks table says "2 new · 3
  fixed since …", and a "Fixed since the previous run" section lists what's gone. `findings.json` has `"new": true`
  on new open findings and a `fixed` list; each check's entry has its `changes`. A run where a project couldn't be
  audited says what's new but calls nothing fixed.
- **`--fail-on <severity>`:** exit 1 only for open findings of that severity or above.
- **`--save-baseline` and `--baseline`:** accept the current findings (in `<dataDir>/security/baseline.json`, on this
  machine), then count only the others for the exit code: a pre-push hook that the backlog doesn't block and that
  running again doesn't pass. The baseline changes only with `--save-baseline`.
- **`findings.sarif`** next to `findings.json`: SARIF 2.1.0 with open and suppressed findings (the reason as an
  external suppression), the finding ID as the fingerprint, GitHub's `security-severity`, locations for findings in a
  file.
- The scanboard-fix skill takes `new` as an argument, and says what `new` and `fixed` mean.

### Changed

- Without the new options, the exit code is as before.
- scanboard is published from GitHub Actions (`publish.yml`): staged with npm provenance, live once a maintainer
  approves it with 2FA. CI runs on Linux, Windows and macOS.

## 0.4.0

### Added

- **npm projects in `audit`.** A node project with `package-lock.json` (or `npm-shrinkwrap.json`) is audited with
  `npm audit --json` (npm 7 or later), all dependencies and then `--omit=dev` to tell production from dev ones, from
  the lockfile alone. npm's report has no installed versions, paths or patched versions: the versions come from
  `package-lock.json`, the fixed version from the advisory's vulnerable range or npm's `fixAvailable`, and the direct
  dependency that pulls a package in from the report's `effects`. The fix follows npm: the version to install, the
  direct dependency to upgrade, `npm audit fix` (`--force` only past a major version), or an `overrides` entry. The
  same advisory on the same package has the **same finding ID as with pnpm**, so suppressions survive a move from one
  to the other. pnpm still wins when a folder has both lockfiles; yarn and bun projects are still reported as not
  supported.
- `test/fixtures/node-npm`: an npm sample (`pnpm fixtures node-npm`), and recorded `npm audit` output in
  `test/samples/`.

### Changed

- The audit check's label in the reports is "dependency audit" (it was "pnpm audit", also for Python and .NET).
- `scanboard doctor` asks for pnpm only when a pnpm project needs it, checks npm (7 or later) for npm projects, and
  says which node projects have no lockfile, or a yarn or bun one, and so aren't audited.
- `scanboard init` in an npm project (`package-lock.json` at the root, no `pnpm-lock.yaml`): `npx scanboard` in the
  VS Code entries and next steps, `npm i -D` in the install hint.

## 0.3.2

### Fixed

- CodeQL report: a code snippet is read from disk only inside the repository. The path came from the SARIF file
  unchecked, so a `../` or absolute path would have shown a file outside it (flagged by Socket's analysis of 0.3.1).

### Changed

- README: npm, Socket, Node and licence badges; a "What leaves your machine" section, check by check.

## 0.3.1

### Changed

- `scanboard doctor` notes CodeQL's licence terms whenever the `codeql` check would run: free only for code under an
  OSI-approved licence, anything else needs GitHub Code Security. The note doesn't change the exit code.
- README: CodeQL's terms spelled out (OSI-licensed code only, automated runs only on GitHub.com, per user).
- `docs/install-codeql.md`: scripts that install or upgrade the CodeQL CLI in a folder of its own, for Windows
  (PowerShell) and Linux or macOS (bash), shipped in the package; "CodeQL CLI not found" points to it. On Linux and
  macOS, scanboard also looks for the CLI in `~/.local/share/codeql-home/codeql`, where the script installs it.
- `docs/install-docker-scout.md`: the same for the Docker Scout plugin, for Docker Engine without Docker Desktop or a
  newer plugin than Docker Desktop's, shipped in the package; `doctor` points to it when the plugin is missing.
- README: why the npx commands are pinned to a version, and `@latest` for a quick try. A test keeps that version equal
  to `package.json`'s, and checks that every doc the README links to is in the package.

## 0.3.0

Python and .NET projects, and repositories that mix them with Node ones. Nothing changes for a Node project: same
checks, same report, **same finding IDs** (a test pins those 0.2.0 computes). Upgrading needs no edit; the first
CodeQL scan rebuilds its database once (its folder layout changed).

### Added

- **`projects`** in `scanboard.config.json`: the projects in the repository (`node`, `python`, `dotnet`) and their
  folders. Not set: detected at each run from the files git sees; `scanboard init` writes what it detects, and
  `scanboard doctor` warns when the repository no longer matches the list. The projects decide the defaults of
  `areas`, `codeql.pathsIgnore` and `semgrep.configs`: for a node project at the root, the same as 0.2.0.
- `audit` runs once per project and merges the findings; a project that can't be audited is reported next to the
  others' results instead of failing the check.
- **Python projects:** `audit` with uv and pip-audit (from `uv.lock`, `Pipfile.lock`, requirements files or a plain
  `pyproject.toml`, production and dev dependencies told apart), severity and score from OSV (advisory IDs only,
  cached for a week); CodeQL for Python; Semgrep's `p/python`.
- **.NET projects:** `audit` with `dotnet restore` and `dotnet list package --vulnerable --include-transitive`
  (NuGet's severity; the fixed version from OSV), one finding per advisory and package across projects, a dev
  dependency only when test projects alone use it; test projects' folders count as tests; CodeQL for C#, without a
  build; Semgrep's `p/csharp`. The .NET CLI's telemetry is turned off for these runs unless set otherwise.
- `scanboard tool codeql --language <l>`.
- `scanboard init` in a repository where scanboard isn't installed: the VS Code entries run
  `npx -y @websolutespa/scanboard@<version>`, and the `$schema` links point to that version on unpkg.

### Changed

- **The repository root:** the nearest folder with `scanboard.config.json`, else the git top level (0.2.0: the nearest
  `package.json`). Only different when running from a sub-package of a monorepo without a config.
- CodeQL keeps one folder per language, `<dataDir>/codeql/<language>/`: the first scan after upgrading rebuilds the
  database once. The reports stay at `<dataDir>/codeql/results.md` / `.html`.
- Python test files (`test_*.py`, `*_test.py`, `conftest.py`) count as tests; CodeQL help links point to the rule's
  language.
- The secret scan skips Python virtual environments and caches, the dotnet projects' `bin/` and `obj/`, and in an
  image the installed Python packages and the shared .NET runtime: third-party content, covered by audit and Scout.

### Fixed

- **Run through `npx` (or `npm exec`), the audit of a node project was silently empty:** npx points `npm_execpath`
  at npm's CLI, which scanboard took for pnpm, so `npm audit` ran instead and its report, which has no `advisories`,
  read as "clean". scanboard now uses `npm_execpath` only when it is pnpm's (and runs pnpm's native binary when that
  started it), and a report that isn't pnpm audit's is an error, never "clean".
- The working-tree secret scan read scanboard's own output folder, where CodeQL's databases hold copies of the
  sources: a leaked key was reported again at meaningless places inside them. The whole data folder is skipped now
  (it only holds copies of what is scanned at its source).
- The "no local image" message pointed to a VS Code task `init` doesn't create: it now says `scanboard --build`.

## 0.2.0

### Breaking: two files renamed

- `security-suppressions.json` is now **`scanboard.suppressions.json`**, next to `scanboard.config.json`. The old
  name is no longer read.
- The config schema `schema.json` is now **`config.schema.json`**.

To upgrade a project set up with 0.1.0:

```bash
git mv security-suppressions.json scanboard.suppressions.json
```

and in `scanboard.config.json`, point `$schema` to `./node_modules/@websolutespa/scanboard/config.schema.json`.
Optionally, add `"$schema": "./node_modules/@websolutespa/scanboard/suppressions.schema.json"` to the suppressions
file (`scanboard init` writes both for a new project).

### Added

- **`report.html`**, next to `report.md` and `findings.json`: filters by severity, check, area and text (kept in the
  URL), each finding's details under it, file links that open VS Code at the line, a button that copies a suppression
  entry, and a reload every few seconds while a check runs. A single file that loads nothing from the network; a
  Content-Security-Policy lets only its own style and script run.
- **`--open`** opens `report.html` in the browser at the end of a run, also with `--report-only`.
- **`suppressions.schema.json`**: the editor checks each suppression as the run does (a finding ID, a reason of at
  least a sentence, a `YYYY-MM-DD` expiry).

### Changed

- The reports cover the checks in `checks`, plus any named on the command line or running: a check taken out of
  `checks` no longer shows its last result.
- `scanboard doctor` warns about a missing tool or image only when a configured check needs it, and reports `scout`
  configured without a Dockerfile to build the image.
- `scanboard init` in a project without a Dockerfile leaves `scout` out of `checks`, since there is no image for it to
  scan (add it back once there is one).

### Fixed

- The image secret scan no longer reports Node.js's own C/C++ headers (`usr/local/include/node/`, in every official
  node image), where a V8 constant tripped gitleaks' generic API key rule.

## 0.1.0

First release: pnpm audit, Docker Scout, gitleaks, Semgrep and CodeQL in parallel, one report of every open finding,
stable finding IDs, suppressions with reasons, `scanboard init` and `scanboard doctor`, and the scanboard-fix skill.
