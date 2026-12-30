# Roadmap

Written 2026-12-02, after 0.4.0. One file for what comes next: the rules every change keeps, then the milestones in
the order they're worth doing, then what's out of scope and why. A milestone that grows past a few days gets its own
plan file next to this one when work on it starts. Its outcome goes in the CHANGELOG, and this file is updated.

What shipped is in the [CHANGELOG](../../CHANGELOG.md): Node (pnpm), Python and .NET projects (0.3.0), npm projects
(0.4.0). The plan that brought Python and .NET (`docs/plans/multi-ecosystem.md`) is in the git history, up to 0.4.0.

## Rules every milestone keeps

**What scanboard is.** A developer tool, run on demand: deterministic scanners, run locally and in parallel, one board
of every open finding with its fix. Not a CI gate (options for CI are opt-in), and no LLM inside a check: the same
code gives the same findings, so suppressions and "fixed" mean something.

**Compatibility.**

1. Finding IDs are a public API: suppressions and commits refer to them. A test pins the IDs each converter computes;
   changing how one is computed is a major version.
2. Existing configs stay valid; a new setting has a default that keeps today's behaviour.
3. Anything that leaves the machine is listed in the README's "What leaves your machine" table, check by check.
   Never source code; package names and versions to the registries that already serve them; advisory IDs to OSV.

**How a new audit ecosystem is added** (pnpm, npm, PyPI and NuGet were done this way):

- `audit` stays one check, with one adapter per project merged by `mergeAudit`. A project whose tool is missing or
  fails is a `problem` for that project, never a crash, and doesn't hide the others' findings.
- The ID key is `${advisory}\0${ecosystem}\0${name}`, with the GHSA as advisory whenever there is one; npm's is
  `${advisory}\0${name}`, shared by pnpm and npm.
- Production and dev dependencies told apart, by the tool's own option when it has one.
- Severity and fixed versions from the tool; what it leaves out from OSV (advisory IDs only, cached 7 days,
  offline-safe: said in the finding, never an error).
- A report that isn't the expected shape is an error, never "clean": the npx bug of 0.3.0 was exactly that.
- A pure converter in `findings.mts` plus a module for the format (`npm.mts`, `python.mts`, `dotnet.mts`), tested on
  output recorded from the real tool in `test/samples/`.
- `doctor` (the tool, only when a project needs it), `init`, the README, the `scanboard-fix` skill's fix recipe.

**Sample projects** in `test/fixtures/`: manifests and lockfiles stored as `*.fixture`, so neither Dependabot nor
scanboard's own detection counts them here; no secret stored in full (`make.mts` writes a random key into the
assembled copy). `pnpm fixtures <name>` assembles one, ready to scan.

**Before a release:** `pnpm verify`; the packed tarball run through `npm exec` (as npx would) on each sample
affected; the ID snapshot unchanged unless the version is major; README, CHANGELOG, version.

## Milestones

Estimates are rough, for one person, spike included. "To confirm" marks what a spike has to settle first.

### 1. CI for scanboard itself, and publishing with provenance

**Status:** done 2026-12-02: `verify.yml` green on Linux, Windows and macOS, Node 22 and current, the audit end to
end on Linux and Windows (its first run found a test that assumed Windows paths); the trusted publisher set on
npmjs.com, and the first release through `publish.yml` the same day. Every release since 0.5.0 is published from it,
staged and approved with 2FA, with npm provenance (0.10.0 on 2026-12-17 too).

**Why.** There's no workflow in the repository. Much of the code handles Windows (`cmd.exe` for pnpm and npm, 8.3
temp paths), and Linux and macOS have only been checked by hand. Provenance links the published package to its source
and build: for a security tool, a credibility point, and Socket shows it.

**Scope.**

- `.github/workflows/verify.yml`: `pnpm verify` on Ubuntu, Windows and macOS, Node 22 and the current release, on
  every push to `main`.
- An audit-only end-to-end job on Ubuntu: build, assemble the `node-npm` and `mixed` samples, run the audit check on
  each and compare the finding count (needs the network: the registries).
- `.github/workflows/publish.yml`, started by hand (`workflow_dispatch`; this repository uses no tags): build, verify,
  `npm stage publish --provenance` with npm's trusted publishing (OIDC), so no npm token is stored in GitHub; the
  version goes live when a maintainer approves it with 2FA. (First planned as a direct `npm publish`: npm refused it,
  since the trust relationship allows only staging, which is npm's recommendation.)

**Done when** a push shows three green platforms, and a release is published from the workflow with the provenance
badge on npm.

**Estimate:** half a day to a day.

### 2. New and fixed since the last run; opt-in exit thresholds; SARIF

**Status:** done in 0.5.0 (2026-12-02). One change from the plan below: the exit code doesn't use "new since the last
run", which moves at every run (a failed pre-push hook would pass when run again). `--baseline` counts what's missing
from a baseline saved on purpose with `--save-baseline`; the reports keep "new since the previous run" as feedback.
SARIF is always written (no flag). Not done: a team baseline committed to the repository.

**Why.** On a project with 40 open findings, what matters after a change is "you introduced 2, fixed 3". IDs are
stable, so this is mostly a diff. It also makes a sensible pre-push hook possible: fail on new findings only, never
on the backlog.

**Scope.**

- Each check, before its result replaces `checks/<check>.json`, compares the new IDs with the previous ones of the same
  check: `new` and `fixed` stored with the result, with the previous run's commit and date.
- Reports: a "New since <commit>" marker on findings and a "Fixed since" list; `findings.json` gets the same fields.
- `--fail-on <severity>`: exit 1 only for open findings at or above it; `--new-only`: only for new ones. Without them,
  exit codes as today.
- `--sarif`: `<dataDir>/security/findings.sarif` (SARIF 2.1.0), one result per open finding, the ID as
  `partialFingerprints`, for GitHub code scanning or editors.

**Open questions.** A team baseline (a file committed to the repository, "the accepted backlog") or only the last run
on this machine? Start with the last run; a committed baseline only if asked for.

**Done when** two runs around a dependency change show the right new and fixed findings, and a pre-push hook with
`--fail-on high --new-only` passes on an unchanged backlog.

**Estimate:** 2–3 days (SARIF: about half a day of it).

### 3. PHP projects (Composer)

**Status:** done in 0.6.0 (2026-12-02). What the spike settled (Composer 2.11):

- The report has no installed and no fixed version: `composer.lock` gives the versions, and tells dev packages
  (`packages-dev`) from the others, so one `composer audit` run is enough (no `--no-dev` pass). The fixed version
  comes from the advisory's own `affectedVersions`.
- Severity is there except for advisories only FriendsOfPHP lists (7 of 42 in the sample): no GHSA, so the rule is
  the CVE. OSV's records for them carry only a CVSS 4.0 vector, which scanboard doesn't score yet: they show as
  `medium`, "severity unknown". Scoring CVSS 4.0 would fill them in.
- Abandoned packages: `note` findings with the suggested replacement (Composer itself fails the audit for them by
  default).
- Composer 2.11 refuses to resolve versions with advisories on `composer update` (the sample's lockfile was made with
  `COMPOSER_NO_SECURITY_BLOCKING=1`); `composer audit` is unaffected.

**Only if PHP projects are real for us** (Laravel, WordPress, Drupal sites): likely the largest coverage gap for a web
agency.

**Scope.**

- A new project type `php`: a folder with `composer.json` (and `composer.lock`), detected like the others.
- Audit: `composer audit --format=json --locked` (from the lockfile, no `vendor/` needed) and `--no-dev` for
  production. To confirm: the JSON's shape and whether it carries a severity (else OSV by the GHSA or CVE); abandoned
  packages as `note` findings or left out.
- Fix recipe: `composer update <pkg> --with-dependencies`, or raising the constraint in `composer.json`.
- Defaults: `vendor/` skipped by gitleaks and Semgrep; `p/php` added to Semgrep; areas from the Laravel layout
  (`app/`, `routes/`, `tests/`). CodeQL has no PHP: the check says so for these projects instead of staying silent.
- A `php-composer` sample (a Laravel-shaped app with an old package and a planted SQL injection Semgrep finds).

**Estimate:** 2–3 days, about the size of the npm work plus a project type.

### 4. Runtimes past end of life

**Status:** done in 0.6.0 (2026-12-02), as its own check (`eol`), and with frameworks: the project's direct
dependencies the catalogue knows, at their locked version. Changes from the plan below:

- The whole catalogue is downloaded (`/api/v1/products/full`, about 3 MB, trimmed and cached 7 days) instead of one
  request per product: nothing about the project leaves the machine.
- Packages are mapped to products by endoflife.date's own package identifiers (purls), plus a short table for the
  metapackages it lacks (drupal/core-recommended, symfony/framework-bundle, typo3/cms-core, roots/wordpress,
  Umbraco.Cms); images by its docker identifiers plus a table (php, nginx, alpine, debian, ubuntu, Microsoft's .NET
  images).
- A range (`engines.node`, `require.php`, `requires-python`) is a finding only when every release it allows has
  ended; a version that runs (`.nvmrc`, a lockfile, a FROM tag) is checked as it is. Dev dependencies, test projects
  and build stages are one severity lower.
- Not done: WordPress core outside Composer (`wp-includes/version.php`), `global.json`'s SDK, images in compose
  files.

**Why.** A project on Node 18, .NET 6 or Python 3.8 no longer gets security fixes, whatever its dependencies say. Clients
understand that better than a list of CVEs. Deterministic and cheap.

**Scope.**

- Read the runtime each project targets: `engines.node`, `.nvmrc`, `.node-version`; `TargetFramework(s)`;
  `requires-python`, `.python-version`; `require.php`; and the Dockerfile's `FROM` lines (`node:18-alpine`,
  `python:3.8-slim`, `mcr.microsoft.com/dotnet/aspnet:6.0`).
- End-of-life dates from endoflife.date's API (product names only leave the machine), cached like OSV.
- Findings: past end of life `high`, ending within 90 days `low`, with the date and the version to move to; the file
  and line where the version is set.

**Open question.** Its own check (`eol`, added to the default list; configs that list `checks` keep theirs) or part of
`audit`? Leaning towards its own check: a different source and fix, and an `audit` problem shouldn't hide it.

**Estimate:** 1.5–2 days.

### 5. Trivy as an alternative to Docker Scout

**Status:** done in 0.6.0 (2026-12-02), as a separate `trivy` check a project lists instead of `scout` (the open
question below); merged with `scout` into one `image` check running both in milestone 13. Changes from the plan:

- `--format json` rather than SARIF: it has the package URL, the install path, the status (`will_not_fix`) and the
  OS's end of life, which SARIF flattens.
- Trivy runs from its image, pinned by digest after the March 2026 compromise (GHSA-69fq-xp46-6x23), on a
  `docker save` export (no Docker socket mounted), with its database in a shared Docker volume.
- Infrastructure as code (`trivy config`) came later, as its own check: milestone 12.

**Why.** The image check depends on Docker Desktop's Scout, and Docker Desktop needs a paid subscription for commercial
use in larger companies. Trivy is free (Apache-2.0), scans images without Docker Desktop, and also finds
misconfigurations in Dockerfiles, Terraform, Kubernetes manifests and Helm charts, which nothing in scanboard covers
today.

**Scope.**

- `trivy image --format sarif` (or json) on the same image, its findings converted like Scout's (CVE and package URL).
- Optionally `trivy config` on the repository for infrastructure-as-code misconfigurations.

**Open question.** IDs start with the check name, so Trivy's findings can't keep `scout-` IDs: a separate `trivy`
check that a project chooses instead of `scout` in `checks` keeps every promise; suppressions don't carry over
between the two, and the README says so. Infrastructure as code: inside `trivy` or a check of its own.

**Estimate:** 2–3 days.

### 6. yarn and bun projects

**Status:** done in 0.6.0 (2026-12-02), the native way: the spike found every audit working against today's
registry, each with a production run, and all four package managers giving the same advisories (so the same IDs).
osv-scanner would have lost the production split and changed the advisory source. What the spike found:

- yarn 1's `yarn audit --json`: lines of npm 6 advisories (pnpm's), its `dev` flag always false: the production run
  is `--groups dependencies optionalDependencies`. Yarn 2 and 3's `yarn npm audit --json`: npm 6's report whole.
  Yarn 4's: lines of the registry's bulk advisories, nothing at all when clean, its install state written (removed
  again).
- `bun audit --json` (`--prod`): the bulk advisories, without versions: those come from `bun.lock` (JSON with
  trailing commas). The binary `bun.lockb` isn't read.
- Ranges with only `<=` (the last vulnerable release) name "a release after" it.

**Why.** They're detected and reported as not supported. Less common in our projects than pnpm and npm, so later.

**Scope (the spike picks one way):**

- Native: yarn 1's `yarn audit --json` (lines of npm 6-style advisories, likely readable by today's `fromAudit`), yarn
  2+'s `yarn npm audit --json --environment production`, `bun audit --json`. To confirm: each format, whether yarn 1's
  audit still works against today's registry endpoints, and the production split for each.
- Or osv-scanner on the lockfile, for all of them (also Go, Maven, Ruby later): one tool, but no production/dev split
  for most lockfiles and a different advisory source from the native tools.
- Same advisory and package, same ID as with npm and pnpm.

**Estimate:** 1–3 days, depending on the way chosen.

### 7. SBOM (CycloneDX)

**Status:** done in 0.6.0 (2026-12-02), as `scanboard sbom`, with syft. What the spike found:

- syft reads every lockfile scanboard supports, offline, with package URLs and the licences the lockfile has. Dev
  dependencies: it drops npm's (package-lock.json marks them) and Composer's; from pnpm-lock.yaml, yarn.lock and
  bun.lock only the direct ones, keeping what they pull in (a sample with a dev dependency that has its own showed
  it: scanboard's own SBOM had its 109 dev packages). So scanboard walks each node lockfile's graph from the
  production dependencies (src/node-lock.mts); Python's dev groups go by uv's production export, Pipfile.lock's
  default section or the non-dev requirements files. .NET it reads only from `packages.lock.json`: .NET comes from
  `dotnet list package --include-transitive` instead. Only one cataloger runs per project
  (`--override-default-catalogers`: `--select-catalogers` takes tags only).
- Its subject is the scanned folder and it lists the project as its own dependency (npm, yarn 4, uv): both fixed.
- Native tools were partial: npm and pnpm have `sbom`, yarn, bun and uv don't, Composer's is a plugin that changes
  composer.json, .NET's CycloneDX tool needs its own restore.
- Not done: an SBOM of the image (syft reads `docker save` archives too), SPDX output.

**Only if clients ask for it.** Under the EU Cyber Resilience Act (reporting obligations apply since September 2026,
the rest from December 2027), makers of products with digital elements sold in the EU need an SBOM for each release. Check with the clients before building this.

**Scope.** `scanboard sbom`: one CycloneDX JSON per project, from its lockfile, without the network. Candidates: npm's own
`sbom` command, the CycloneDX tools per ecosystem, or syft for all of them; the spike picks. Not a check (no findings): a
command.

**Estimate:** 1–2 days.

### 8. What scanboard doesn't find

**Status:** the README section is in 0.6.0 (2026-12-02): what the checks can't find (authorization, tenant
isolation, business logic, authentication design, AI features, what isn't in the repository, unpublished flaws and
each tool's blind spots), what covers it, and the two deep audits with why they aren't checks. The import is not
built: still only if such audits become routine.

**Why.** Its scanners don't find broken authorization, tenant isolation or business-logic flaws. Saying so is honest,
and points to the right tool.

**Scope.**

- Now: a README section naming those limits and suggesting an occasional deep audit, run on purpose and with the
  client's agreement where the code is theirs: Cloudflare's security-audit skill, or Claude Security.
- Only if such audits become routine: importing a finished audit's findings (Cloudflare's `findings.json`, or a SARIF
  file) into the board as a dated, imported source, without scanboard running anything.

**Estimate:** an hour for the section; 1–2 days for the import, if ever.

### 9. Code quality: SonarQube

**Status:** done, released in 0.9.0 (2026-12-10). Planned 2026-12-09 on the `sonarqube` branch
([sonarqube.md](sonarqube.md)); phases 1 (what the spike left open), 2 (`scanboard tool sonarqube`), 3 (the findings
and their IDs), 4 (the board: the Code quality section, out of the exit code), 5 (doctor, README, CHANGELOG, the
skill's recipe) and 6 (C# and VB.NET, by building the dotnet projects in a copy) done the same day, then merged.

**Why.** The checks find what's unsafe, not what's in bad shape: reliability bugs, code smells, duplication,
complexity, technical debt. SonarQube Community Build measures those, free for any code.

**Scope.** An opt-in `sonarqube` check: a local SonarQube server and its scanner, both in Docker, nothing leaving the
machine. Only maintainability and reliability issues are read (security stays with Semgrep, CodeQL and gitleaks), and
they appear in a code quality section of the board, with SonarQube's measures. They don't decide the exit code. C#
needs a build: SonarScanner for .NET builds the dotnet projects, on this machine, in a copy of the repository.

**Estimate:** 4–5 days, C# not included.

### 10. Known to be exploited: KEV and EPSS

**Status:** done 2026-12-17. Not a check: `audit`, `scout` and `trivy` add to their vulnerabilities the CVEs, CISA's
KEV listing and FIRST's EPSS (`src/exploit.mts`). The board's order became severity, KEV, area, EPSS, score.

**Why.** A severity rates what an attack could do. On a board with forty high findings, which ones attackers use now
is the better question, and two public catalogues answer it.

**What was settled.**

- Both catalogues are downloaded whole and cached for a day, as endoflife.date's is: nothing about the project leaves
  the machine. FIRST's API would have taken the CVE list instead.
- Read when the check runs, stored with its result: `--report-only` stays offline, and a result says what was known
  when it was made.
- Neither changes a severity, an ID or the exit code. KEV orders within a severity, not above it: the assessment's
  risk of a component, the tiles and `--fail-on <severity>` all go by severity.
- `--fail-on exploited` (and `high,exploited`) counts the findings in KEV, only when asked. A check's result says
  whether KEV was read (`kevChecked`): when it wasn't, the gate exits 2 rather than pass (a report that isn't the
  expected shape is an error, never "clean").
- npm 7+, yarn 4 and bun name no CVE: OSV gives it, by the GHSA alone (rule 3 holds: advisory IDs only).
- Not done: CVSS 4.0 scores.

### 11. GitHub Actions workflows

**Status:** done 2026-12-17. Not a check of its own: a repository with workflows in `.github/workflows` gets Semgrep's
`p/github-actions` among its default rulesets and CodeQL's `actions` language beside the projects' languages.

**Why.** A workflow runs with the repository's secrets and can publish its releases: an injection there reaches
further than one in the application. Both tools already had the rules; nothing ran them.

**What was settled.**

- No setting: the workflows are detected (a `.yml` or `.yaml` file in the folder). `semgrep.configs` set in the
  file stays as written (rule 2: existing configs stay valid).
- The workflows are beside the projects' languages, not one of them: when CodeQL can't build their database (on
  Windows its extractor is a PowerShell script the execution policy can stop), the result is partial, as an audit
  with a project that couldn't be read, and the other languages' findings count. scanboard doesn't change the
  execution policy or unblock files: it says what stopped the scan.
- Findings in `.github/` are `config`, also where the whole repository is the application.
- Not done: zizmor or actionlint as a third opinion; pinning advice for actions (`uses: …@<sha>`) beyond what
  Semgrep's rule says; other CI systems (GitLab CI, Azure Pipelines).

### 12. Infrastructure as code

**Status:** done 2026-12-17, as the `iac` check: `trivy config` on the repository (`src/trivy.mts`, `fromIac`
in `src/findings.mts`).

**Why.** Milestone 5 left it out: Dockerfiles, Kubernetes manifests, Helm charts and Terraform decide how the app
runs (as root or not, which ports are open to whom), and nothing in scanboard read them but Semgrep's `p/dockerfile`.

**What was settled.**

- Its own check, not part of `trivy`: its findings are about the repository's files, not an image, it needs no
  build, and a project on `scout` runs it too. A default check; configs that list their checks keep them (rule 2),
  and `doctor` notes it's missing.
- The checks built into the pinned image, with no network: no bundle downloaded at each run, nothing leaves the
  machine, the same image gives the same findings. They move with the image's digest.
- The files git sees, as Semgrep and CodeQL read: what git ignores and the data folder skipped. The `.git` folder
  is hidden under an empty one: Trivy otherwise asks git about every file before applying any skip (24 s instead of
  2 on this repository) and copies the branch, the commit and the author into its report.
- A finding's key is the check ID, the resource and the flagged lines' code (as Semgrep's), so moving a block
  keeps its ID; one with no line (a missing `USER`) keys on the file.
- OWASP `A02:2025` for every finding: Trivy gives no CWE.
- Not done: Compose files and GitHub Actions workflows (Trivy has no checks for them; Semgrep and CodeQL read the
  workflows); checks of one's own (Rego); Trivy's `--include-non-failures` for a list of what passed.

### 13. One image check: Docker Scout and Trivy together

**Status:** done 2026-12-17: `scout` and `trivy` are one check, `image`, running both scanners at the same time
(`mergeImageScans` in `src/findings.mts`, `trivySourcePackage` in `src/trivy.mts`). **Breaking**, against rules 1
and 2 on purpose: the IDs (`image-…`) and the `checks` names changed, and a config listing `scout` or `trivy` is
refused with what to write instead; no compatibility layer. The release that carries it is marked breaking (0.10.0:
the minor is the major while scanboard is 0.x).

**Why.** Two checks for the same image, one to choose, and the choice cost findings: on the same images the two
reported different CVEs (Scout what upstream fixed, Trivy what the distribution has a record of, including what it
leaves unfixed). Running both and showing one list keeps both and drops the choice.

**What was settled.**

- One ID per CVE and package whichever scanner found it: the key (`imageKey`) is the advisory and the package URL
  without qualifiers, percent-encoding undone and a Debian epoch dropped. Measured on two images: npm packages matched
  83 of 83 shared pairs as they were; OS packages matched only once Trivy's binary packages (`libssl3`,
  `libcrypto3`) were named by their source package (`openssl`), as Scout names them: 52 of 52 on Alpine, 68 of 71
  on Debian.
- Found by both: Trivy's title and link (no login), the distribution's severity and fixed version for an OS package,
  the higher severity and the lower fixed version otherwise; the details say who found it.
- Scout only when its plugin is installed, so the same config runs anywhere; without it, a partial result (the
  findings only Scout gives aren't "fixed"). `imageScanners` leaves one out on purpose (rule 3: Scout sends the
  package list to Docker).
- Not done: matching an advisory named differently by the two (a GHSA here, its CVE there) or attributed to another
  package (Scout files express's CVE-2022-24999 under express, Trivy under qs): two findings, each saying who found it.
  Grype as a third scanner.

### 14. The skill: plan, reachability, references; escalations on the board

**Status:** done 2026-12-17. In the skill: `/scanboard-fix plan` (the triage table alone: no branch, edit, commit or
re-run), reachability as triage evidence for dependency findings, and the per-ecosystem recipes (and the code quality
ones) moved to `references/`, read only for the findings at hand; `init --skill` copies the folder. In scanboard:
`"escalations"` in `scanboard.json` (`applyEscalations` in `src/findings.mts`), shown by the reports, the terminal,
`findings.json`, the assessment (section 3.3) and the VDR. Rule 2 holds: a new optional key; the assessment's sections
3.3 and 3.4 are now 3.4 and 3.5.

**What was settled.**

- An escalation accepts nothing: the finding keeps its place (open, or suppressed for a `kev` with no fix yet) and
  its weight in the exit code. It records who has to act, so a key to rotate doesn't live only in a session's summary.
- `owner` is optional, and the skill writes one only when the user or the project's docs name who: a guessed owner
  is worse than none. An entry whose finding is gone is listed for cleanup, as an unused suppression is.
- Reachability is evidence, never a decision: a package not imported is still upgraded when a fix exists, and it
  backs a suppression only with the rest of the rules (no fix yet, an expiry, how it's known not to run). It's the
  skill's search through the sources, not a check: no call graph, and `unknown` when packages load by name.
- Not done: the other per-check recipes (eol, image OS packages, iac) stay in SKILL.md, short and common to most
  runs; SARIF doesn't carry escalations.

### 15. The pinned scanners, moved by a command

**Status:** done 2026-12-18 (the first of the notes below): `pnpm pins` (`scripts/pins.mts`), two VS Code tasks, and
two launch entries (the same under the debugger).

**Why.** The scanners run from images pinned by digest, constants in `src/` that Dependabot can't read, so they moved
only when someone remembered, and a scanner left behind finds less. Moving one by hand was a checklist (a release out
for some weeks, the same digest on two registries) easy to skip.

**What was settled.**

- What's pinned: Trivy, syft, Semgrep, SonarQube and the Node.js its CLI scanner runs in (images), that scanner (a zip
  per architecture, by SHA-256), SonarScanner for .NET (a NuGet
  package). Not Docker Scout or CodeQL: installed by the user, not pinned by scanboard.
- Ready: the highest stable release out for two weeks (`--min-age`), as Dependabot's cooldown; its image on Docker
  Hub; the same digest on the project's second registry (ghcr.io for Trivy and syft, public.ecr.aws for Docker's
  official images). Semgrep has none: Docker Hub only, said so.
- Read with the registries' HTTP API (HEAD requests: no pull, no Docker, no rate limit spent on Docker Hub), the
  versions' dates from GitHub's releases, the scanner's SHA-256s from SonarSource.
- Alarms, and that scanner doesn't move: the pinned tag pointing to another digest (Trivy's tags were re-pushed by an
  attacker in March 2026), a mirror disagreeing, the pinned digest gone. Docker's official images are rebuilt under the
  same tag when their base image changes: SonarQube's rebuild is an update, not an alarm.
- `--write` changes the sources and the README's examples, runs Prettier and `pnpm verify`, prints a CHANGELOG line;
  never commits (moving a scanner is a change to review: its output may differ). A test keeps the README's examples on
  the pinned versions, and the tests that named a pinned version read the constants now.

### 16. Vendored front-end libraries, in audit

**Status:** done 2026-12-18 (the second of the notes below): `src/libraries.mts`, a part of `audit`. First a check of
its own (`libraries`); moved into `audit` before any release, so its `libraries-…` IDs were never published.

**Why.** A jQuery, Bootstrap or Moment copied into `wwwroot/lib`, `public/` or a theme folder, or loaded from a CDN
by a page, is in no lockfile, so `audit` never saw it, and legacy agency sites are full of them.

**What was settled.**

- Part of `audit` (the user's choice, as for the install posture and WordPress): the same kind of finding, a known
  advisory in third-party code the site ships, with KEV and EPSS. One part for the whole repository, beside the
  projects' (findings `audit-…`, their ID keyed `libraries`, the file or URL, the library, version and advisory);
  only when there's a script or a page to read, so a repository without them downloads nothing; the signatures
  unreachable is that part's problem, not the check's. `node_modules`, Yarn's `.yarn/` and `.pnp.*` left out.
- retire.js's signatures (`jsrepository-v5.json`, the file its CLI uses; Apache-2.0, updated every few days),
  downloaded whole and cached for a day, as the KEV catalogue is. Its matching ported, not run: content, then a
  rewrite of the content, then SHA-1, then file name; CDN URLs. Its `func` and `ast` extractors left out (they need
  to run or parse the code). npm CDN paths (`/npm/name@version/`, `/name@version`) read besides: retire.js's URL
  signatures have the cdnjs and code.jquery.com forms only.
- Minified bundles that inline a library: found when the library's version comment or its minified version string
  survives (the signatures' content regexes); one bundle can give several libraries.
- One finding per advisory of each copy (the file in its ID); a CDN URL's are per URL without its scheme, the pages
  that load it listed. The fix names the version that clears every advisory of the copy; the signatures' "below
  2.999.999" (the next major) and "999.999.999" (no fix) read as such. KEV and EPSS apply, as for `audit`.
- Not done: LibMan's `libman.json` and Bower's `bower.json` (the files they copy are read, which is what ships); a
  library on a CDN loaded by a script, not a tag; the libraries retire.js has no signature for.

### 17. The install posture of node projects, in audit

**Status:** done 2026-12-18 (the third of the notes below): `src/posture.mts`, its findings `audit`'s.

**Why.** The attacks on npm now are malicious releases of real packages, run by their install scripts within hours of
publishing, more than old CVEs; a project's settings decide whether one runs, and its lockfile whether it installs
from somewhere no audit can name.

**What was settled.**

- Part of `audit` (the user's choice), not a check of its own: findings `audit-…` with `posture/…` rules, in the
  `config` area, without `package` (no KEV or EPSS). Read from the project's files, so a project whose package
  manager is missing still gets them; `mergeAudit` keeps them when every audit failed.
- Severities: install scripts unrestricted, git or tarball dependencies, registry packages without integrity:
  medium; no minimum release age, a registry host the project doesn't configure: low; one step lower when only dev
  dependencies are concerned. One finding per rule and project (per host for registry-host), listing the packages:
  the board doesn't fill with one per dependency.
- Only whether an allowlist exists, not what it allows: what it approves is the team's decision.
- The defaults by version, from each package manager's changelog (2026-12-18): pnpm 10.0 blocks builds, 10.16 has
  `minimumReleaseAge`, 11.0 defaults it to a day (settings from `pnpm-workspace.yaml` alone); npm 11.10 has
  `min-release-age`, 11.16 `allowScripts` and `strict-allow-scripts`, 12.0 blocks unapproved scripts and git and
  remote dependencies; Yarn 4.10 has `npmMinimalAgeGate`, 4.14 defaults `enableScripts: false`, 4.15 the gate to a
  day; bun has always run only trusted packages' scripts, 1.3 has `minimumReleaseAge`.
- The version judged: the declared one (`packageManager`, an exact `devEngines.packageManager`), else the one that
  ran the audit; neither, the settings aren't judged. Only the repository's files: a user's `~/.npmrc` protects one
  machine.
- Not done: uv (the same questions for Python: `exclude-newer`, sources other than the index), pnpm's `trustPolicy`,
  npm 12's `allow-git` and `allow-remote` settings themselves (the lockfile's git and URL entries are the finding).

### 18. WordPress outside Composer: listed, core's line checked

**Status:** core and the inventory done 2026-12-18 (the fourth of the notes below): `src/wordpress.mts`, a
`wordpress` project type. The plugins' and themes' vulnerabilities: dropped 2026-12-19, no feed is practicable.

**Why.** Agency sites are often WordPress installed by hand or by its own updater: no lockfile, so neither `audit`
nor `eol` saw them, and a board without them looked clean.

**What was settled.**

- The feed, dropped 2026-12-19 (the user's choice: not practicable). Its terms, read that day: Wordfence
  Intelligence's v3 feed is free "for personal and commercial use", downloadable whole, and its licence allows
  redistribution, but each user needs a Wordfence account and a key of their own (sharing one is forbidden), which
  Wordfence may revoke at any time, and every finding must carry the record's copyright notice, licence and link (and
  MITRE's for CVEs). WPScan's needs a paid licence for commercial use and forbids caching; Patchstack's whole database
  is for partners only. What the feed would have been, from Wordfence's own CLI (`wordfence/api/intelligence.py`,
  GPL-3.0): a GET of
  `https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner` (or `/production`, with CVE, CVSS, CWE
  and remediation), a bearer key, one JSON object keyed by record ID; each record's `software` (`core`, `plugin` or
  `theme`, the slug, `affected_versions` as from/to ranges with inclusiveness, `patched_versions`) and `copyrights`
  (the notices and licences a display must keep).
- A project type (the user's choice: part of `audit`, as each ecosystem is): `wordpress`, a folder with
  `wp-includes/version.php` or with plugins or themes in `wp-content/`; a repository of `wp-content` alone is
  declared. Core and the uploads skipped by CodeQL (JavaScript stays on for the themes' scripts), `p/php` added.
- Core's folders (`wp-admin`, `wp-includes`) are WordPress's: no project in them (6.8.2 ships
  `wp-includes/sodium_compat/composer.json`, which made `audit` fail), and the front-end libraries leave them out (on
  a real 6.8.2, 48 findings in the TinyMCE, lodash and Plupload core bundles, which only core's update changes:
  `eol`'s).
- In `audit`: the site listed (core, plugins, must-use plugins, themes, from their headers as `get_file_data` reads
  them) and reported as not checked (`AuditPart.unchecked`): in the reason, never clean; alone, the check is skipped.
- In `eol`: core's version as a pin. endoflife.date gives the lines before 4.7 an end of life and the later ones
  none (WordPress backports security fixes to them all), so a line alone says little; the catalogue's latest release
  per line says more: a version behind it lacks the security releases since (`eol/wordpress/behind`, medium; core in
  Composer too, not an image's tag).
- `sbom`: core by WordPress's CPE (a generic package URL: there's no type for WordPress), plugins and themes by slug.
- Not done: the feed; WordPress's `Requires PHP` against the PHP in use; a theme nested a folder deeper; a
  `WP_CONTENT_DIR` moved elsewhere (Bedrock's `web/app` is Composer's: a `php` project).

### 19. The SBOMs to Dependency-Track

**Status:** the upload done 2026-12-18 (the fifth of the notes below): `src/dependency-track.mts`,
`scanboard sbom --upload`. VEX for the suppressions, later.

**Why.** A dormant client project is never scanned, so a new advisory against it goes unseen. Dependency-Track
re-checks every SBOM it holds against new advisories, answers "which projects use this package at this version" and
notifies by itself; `scanboard sbom` already wrote the SBOMs.

**What was settled.**

- Only `scanboard sbom --upload` sends (the user's choice): not the checks, not `scanboard` with no arguments; an
  upload is a deliberate act, in a release script or a scheduled job.
- Where, in `scanboard.json`: `dependencyTrack.url` (http allowed, `doctor` warns for hosts but localhost; no
  credentials in it), `tags`, `parent`. The key only from `DEPENDENCYTRACK_API_KEY` (environment, `.env.local`,
  `.env`, as Semgrep's token), never printed.
- Naming (the user's choice): the repository's folder, with ` · <type> <folder>` when it has several projects; the
  client in tags (`scanboard` always) and an optional existing `parent`. Version: the git branch (the user's choice),
  the default one (origin's `HEAD`, else `main`/`master`) as `isLatest`; a detached `HEAD` refuses to upload.
- The API, from Dependency-Track's source (4.14.8 and 5.2.3): `POST /api/v1/bom` multipart (`autoCreate`,
  `projectName`, `projectVersion`, `projectTags`, `parentName`, `isLatest`, `bom`), `X-Api-Key`; the token
  followed at `/api/v1/event/token/{token}` (`/v1/bom/token` is deprecated since 4.11); `/api/version` without a key
  for `doctor`. Permissions: `BOM_UPLOAD` and `PROJECT_CREATION_UPLOAD`; 401 and 403 say which.
- Everything checked before any SBOM is made (the setting, the key, a branch): a run doesn't half-upload for a
  missing key. A refusal is that project's (exit 2), the SBOM still written.
- Not done: the suppressions as VEX (`PUT /api/v1/vex`); a `--version` other than the branch (a release tag);
  removing a project's old branches from the portfolio.

### 20. Scheduled runs that tell what's new

**Status:** done 2026-12-18 (the sixth of the notes below): `src/schedule.mts` (`scanboard init --schedule`),
`src/notify.mts` and `src/notify-run.mts` (`scanboard notify`).

**Why.** A dormant project is never scanned, yet its findings change: dates pass, advisories are published.

**What was settled.**

- GitHub Actions only (the user's choice), a workflow `init --schedule` writes; Azure DevOps or GitLab when a client
  repository there needs it.
- `eol` and `audit` (the user's choice): what changes with no code change. `image` would need the image built in the
  job.
- Every N days, 7 by default (the user's choice): `SCANBOARD_EVERY_DAYS`, a repository variable, so the interval
  changes without editing the file. Cron can't say "every 10 days": it fires daily and a first job decides from the
  newest previous-run artifact's date (an hour's slack). The previous run is an artifact kept 90 days and fetched by
  run ID, not the cache, which drops an entry unused for 7 days. It's kept only once the notification went out, so a
  failed notification is told again the next day.
- Where (the user's choice): a GitHub issue always, a webhook when `SCANBOARD_WEBHOOK_URL` is set. One issue, found by
  a marker in its body, commented while open (a comment notifies its watchers); closed is "handled". The issue and the
  job summary carry titles and locations (as visible as the repository itself); the webhook, which leaves for another
  service, counts, IDs and the link only. Teams' workflows (Power Automate: `*.logic.azure.com`,
  `*.powerplatform.com`) get an Adaptive Card, Slack `{ text }`, any other URL plain JSON.
- What's told: new open findings and failed checks (a failure is never silence). A first run, or one after the
  artifact expired, compares nothing and says so: no flood of "new".
- `notify` is its own command reading `findings.json`, not a flag of the run: testable, and the run's exit code
  stays what it is (the workflow ignores it: `|| true`).
- The tools set up from the projects when the file is written; actions pinned to SHAs (a test keeps them equal to
  scanboard's own workflows'), corepack pinned (Node 25+ no longer bundles it).
- Not done: other CI platforms; `image` on a schedule; updating an existing workflow in place (`init` only adds).

### 21. A licence policy, in audit

**Status:** done 2026-12-18 (the seventh of the notes below): `src/licences.mts` (the policy, SPDX expressions, each
source's format), `src/licence-sources.mts` (the lockfiles, the installed packages, the registries), `fromLicences`.

**Why.** A proprietary client project mustn't ship a copyleft dependency, and nothing said which it had.

**What was settled.**

- Part of `audit` (the user's choice), as the install posture is: attached to each project's part, so it's there
  whatever the vulnerability audit did. Kept apart as quality findings are (`licence: true`, `isSecurity` for what's
  security): a Licences section in the report and the assessment, `licences` in findings.json, a SARIF run of its own;
  out of the exit code, the baseline, the security tiles, OWASP, KEV and the VDR.
- The policy in each repository's `scanboard.json` (the user's choice): `deny`, SPDX identifier patterns, and
  `packages` accepted by name or pattern with why (the user's choice: deny plus exceptions). No policy, nothing read.
- The licence from the lockfile, else the installed package, else the registry (the user's choice): package-lock.json
  and composer.lock record it; node_modules (hoisted or pnpm's store, same version), a `.venv`'s dist-info, NuGet's
  packages folder after the restore; the npm registry the `.npmrc` names (by scope), PyPI. Answers cached for good (a
  published version's licence doesn't change); an unreachable registry leaves its packages unjudged, in the reason.
- Production dependencies only, from the same lockfile readers as the SBOM (node-lock.mts; uv's production export,
  Pipfile.lock's default section, non-dev requirements; composer.lock's `packages`; .NET's non-test projects).
- SPDX expressions parsed (`AND`, `OR`, `WITH`, parentheses, any case): denied only when every choice includes a
  denied licence. Not an expression, a licence file or none: unknown, never allowed; a few spellings (`Apache 2.0`,
  `MIT License`) and PyPI's licence classifiers mapped to their identifiers.
- One finding per package (the ID is the ecosystem and the name), its versions together: high when denied, low when
  unknown.
- Not done: counting licence findings for the exit code on request; an allow-list; the NuGet registry for packages
  not restored; WordPress plugins' and themes' `License` headers; licences in the SBOM from these sources.

### 22. Opengrep compared: Semgrep stays

**Status:** settled 2026-12-18 (the eighth of the notes below); nothing in scanboard changed but a line in the README.
Opengrep 2.1.0 against Semgrep 1.188.0, the same rulesets, on this repository, the `mixed` and `iac` fixtures, a
Compose file with and without `version:`, a workflow with what `p/github-actions` looks for, and a WordPress 6.8 site.

**Why.** Opengrep is the open-source fork of Semgrep's engine, made when Semgrep moved features behind a sign-in. If
it did as well, the `semgrep` check would depend on one company less.

**What was settled.**

- Rules: Opengrep still downloads `p/default` and the others from Semgrep's registry, under the same Semgrep Rules
  License (internal use, not offered as a service; it names no engine), so `semgrep.configs` and the "What leaves your
  machine" row would stay. Its own rule set, opengrep-rules, is semgrep-rules as of December 2024, unchanged since
  January 2025, under LGPL 2.1 with the Commons Clause: nothing to move to.
- What decides: the rules the registry serves only to a signed-in Semgrep, which its open engine runs. With
  `SEMGREP_APP_TOKEN` Semgrep found 508 places on the WordPress site against 370 without (112 of them
  `taint-unsafe-echo-tag`), and `missing-healthcheck` and `node-brotli-usage` on Dockerfiles. Opengrep can't sign
  in, and found 393. The rules that need the Pro engine (3 per run here) run in neither.
- Output: the same JSON (`check_id`, `start`, `end`, `extra`, `errors`, `paths`), a valid SARIF of its own, the same
  rule IDs. A finding's key is scanboard's hash of the rule, the file and the matched code, not the engine's
  fingerprint (which differs), so every `semgrep-…` ID would stay. One flag to drop: Opengrep has no `--metrics`.
- Distribution: no image; cosign-signed binaries for Linux, macOS and Windows x86. The Linux one runs in the pinned
  Semgrep image as it is. The Windows one runs without Docker (a 200 MB zip with its DLLs): the same 4 findings on
  `mixed` in 2 s, its paths absolute, to make relative.
- Not signed in, the same rules: the same findings on the fixtures, the Compose file and the workflow (5 there, both);
  on WordPress, 28 places only Opengrep found (24 PHP taint matches, `echoed-request` and `tainted-sql-string`: the
  ones looked at were escaped first) and 5 only Semgrep did. Opengrep is 2 to 6 times faster (WordPress in 119 s,
  Semgrep 277 s, 455 s signed in).
- Semgrep reads no `.mts` or `.cts` file: it lists them as scanned and matches nothing in them (this repository: 0
  findings, Opengrep 18). CodeQL reads them. The README says so.
- Compose: neither. Every `p/docker-compose` rule, in Semgrep's registry and in opengrep-rules, starts from
  `version: ...`: the same file gets 5 findings with the key and none without it, from both engines. The Compose rules
  of scanboard's own are still needed: the ninth note.
- To look at again if the registry rules stop working with another engine, Semgrep stops serving them without a
  sign-in, or Opengrep ships an image to pin.

### 23. The base image: what a rebuild would clear, in image

**Status:** done 2026-12-19: `src/base-image.mts` (the final stage's base, today's packages, the version order, the
sorting and the note), `baseComparisons` in `src/run.mts`. Changes from the plan below:

- By Trivy's report on today's base, not by version: a finding Trivy found in the image is cleared when its
  advisory is gone from today's base. A version comparison was wrong across distribution releases: an image built on
  alpine 3.20 under node:22-alpine, today on alpine 3.25, had busybox fixes of 3.20's that 3.25's busybox didn't have
  yet. Found by Docker Scout only (Trivy can't speak for those): by version (dpkg's order), an OS package's only when
  the image and today's base are on the same release.
- Language packages too, by where they are (`package.paths`, every file a finding was found in, from both scanners):
  the base's when today's base has a package of that name there, or the copy is inside a package tree it ships (npm's
  nested copies a newer npm dropped), or, for Python, in the same `site-packages` (`pip-24.0.dist-info` names its
  version); some copies the base's and some the app's, not sorted.
- Trivy only (`"imageScanners": ["scout"]` gets no comparison); the base pulled with `docker pull` for the image's
  platform, so private registries work with the user's logins.
- A finding in several images sorted differently in each keeps the scanners' fix; each image gets its own note.
- The assessment's key recommendations take the note, the one note there: ranked as the most urgent finding it clears
  ("F-12 (clears high)"), and the vulnerabilities it clears entirely aren't listed again.
- Tried twice. An image built on alpine 3.24.0 under `alpine:3.24`: 58 findings, 27 cleared by a rebuild (openssl,
  musl, zlib), busybox still in today's 3.24.4, curl from the Dockerfile's own `apk add`. An image built on node
  22.11 (alpine 3.20) under `node:22-alpine`, rebuilt on today's (alpine 3.25): of 119 findings, the 76 it said a
  rebuild clears were gone after it, the 38 it said today's base still has were all there (by advisory and package,
  as their IDs carry the version), the app's own `qs` kept the scanner's fix.

**Why.** For an image's OS packages, the most common fix is the same for many findings: rebuild on today's release of
the `FROM` tag. Each finding says so in its own words ("rebuild on a newer base image… or apk upgrade"), but nothing
says which findings a rebuild clears, which the base still carries, and which our own layers added. Today the
`scanboard-fix` skill works it out by hand (`docker pull` the base, compare).

**Not from `docker scout recommendations` or `quickview`.** Tried on `scanboard:latest` (2026-12-19):

- Text only: `-o` but no `--format`. A table to scrape breaks without warning when Scout changes it; a report that
  isn't the expected shape must be an error, never "clean".
- Wrong without provenance attestations: the image was on alpine 3.24.4, Scout took today's `node:26-alpine` (alpine
  3.25) as its base and answered "This image version is up to date", while its three busybox findings were exactly
  what a rebuild clears.
- Scout only: a project scanning with Trivy alone would get nothing.

**Scope.**

- The final stage's `FROM`, read as `eol.mts` reads it (the file and the line). Build stages don't ship: left out.
- That tag pulled and scanned with the scanners the check already runs (Scout, Trivy or both), cached by digest.
- Each image finding in one of three:
  - **a rebuild clears it**: not in today's base, or the base has the package at `fixedIn` or later. Its `fix`
    names the note below: "Cleared by rebuilding on today's node:26-alpine (image-…): scanboard --build".
  - **the base still has it**: in today's base too. Its `fix`: upgrade the package in the Dockerfile (`apk upgrade`,
    `apt-get upgrade`), or move to another tag.
  - **our layers added it**: the package isn't in the base. Its `fix`: our `apk add`, `npm install`.
- One finding per image and `FROM`, while a rebuild would clear at least one: severity `note` (the assessment's own
  meaning: "a maintenance concern"), `area: image`, `rule: image/base-refresh`, at `Dockerfile:<line>` (`file`,
  `line`), `fixable`, no `package` and no `cve`. The title says how many it clears ("node:26-alpine has moved on:
  rebuilding clears 3 of 3 vulnerabilities in scanboard:latest"); `details` lists their IDs.
- Its ID key: the image, the Dockerfile and the `FROM` reference as written, plus `refresh`, never a digest or a
  version, so it stays while the `FROM` line does. A new ID kind, no existing ID changes (rule 1). It comes back as
  new when the base gets fixes upstream, and is fixed after the rebuild.
- What a note gets for free: suppressions (a project that pins its base on purpose), new and fixed, a SARIF note on
  the `FROM` line. Not counted twice: one finding, not the CVEs again; it only exists while those are open, so it never
  changes the exit code alone; the VDR skips it (no `package`).
- Edge cases, each said in the finding or the check's line: a base pinned by digest (the rebuild is a digest bump:
  Dependabot's `docker` ecosystem); `FROM` through an `ARG`; `scratch` and distroless bases; an `image` in the
  config with no Dockerfile in the repository (a prebuilt image: no note, said why); several images, a note each.
- The skill: the note first, then per package what's left after the rebuild.
- README: pulling the `FROM` image from its registry, in "What leaves your machine" (rule 3). No new setting (rule 2).

**The assessment.** Its key recommendations leave notes out, but `image/base-refresh` is one action that clears many
findings: it goes in, ranked as the most urgent finding it clears, and the vulnerabilities it clears entirely aren't
listed again (`recommendations` in `src/assessment.mts`).

**Not in this milestone.** Moving to another tag (a newer line, a slimmer variant, distroless): a judgement call;
`eol` already flags a line ended or behind. Scout's own suggestions, as a hint marked as Scout's, could come later. The
same "one action clears several findings" in `audit` (one parent upgrade, several advisories): not generalised now.

**Estimate:** about 2 days: the base scan and the three-way split, the note and the `fix` texts, the report, the
skill, tests on recorded Scout and Trivy output of an image and its base.

### 24. Compose files, in iac

**Status:** done 2026-12-19 (the ninth of the notes below): `rules/compose` (nine Rego checks and a library),
`rules/schemas/compose.json`, `composeLine` in `src/trivy.mts`, the Compose branch of `fromIac`; `pnpm e2e:iac`.

**Why.** Neither Semgrep's registry nor Opengrep's rules check a Compose file without `version:` (milestone 22), and
Trivy has none (milestone 12): a privileged service or a mounted Docker socket went unreported.

**What was settled.**

- In `iac` (the user's choice), as Rego checks Trivy runs, not Semgrep rules: Compose is configuration, next to the
  Dockerfiles. Written from the Compose specification; Kubernetes' Trivy checks (KSV) set the severities.
- Trivy reads Compose files with its generic `yaml` scanner, which isn't in its default list: `--misconfig-scanners`
  names the defaults plus `yaml` (`IAC_SCANNERS`, to compare with `trivy config --help` when the pin moves). Alone,
  `yaml` takes every YAML file, the Kubernetes manifests included, from the scanners of their kind: the sample's
  manifest lost its 26 findings. A schema (`--config-file-schemas`: a `services` map, no `apiVersion` or `kind`)
  keeps it to Compose files, whatever their name; this repository's `compose.yaml` is read, its lockfile and
  workflows aren't.
- Trivy gives no lines for plain YAML, and scanboard has no runtime dependency to parse it: each check sets its
  resource to the setting's path (`services.admin.security_opt[label:disable]`, the item for a list), the ID keys on
  it (a line moved keeps it; a service renamed is a new finding), and `composeLine` finds the line by indentation. A
  setting from an anchor (`<<: *defaults`) falls back to the service's line.
- A Rego check that doesn't compile or matches nothing is dropped without an error (a helper named `set`, a built-in,
  did that; `not f(x.missing)` matched nothing): `pnpm e2e:iac` runs the rules on the sample with the pinned Trivy and
  checks every finding, and that Kubernetes, Helm and Terraform keep theirs. A CI job on Linux.
- Then, the same day: sensitive host paths mounted (`0007`, high: the root, `/etc` but not `/etc/localtime`,
  `/root`, `/proc`, `/sys`, `/boot`, the engine's state, a home's keys; read-only said, not spared), and ports
  published on every interface (no address, `0.0.0.0` or `::`; `${…}` counts as a value): a database's, a queue's,
  a cache's or the engine API's (`0008`, medium, by the container's port), any other but HTTP and HTTPS (`0009`,
  low). `composeLine` finds the list item itself before a line that has it (`80` isn't `8080:8080`'s).
- Not done: `extends:` and `include:` (other files, resolved by Compose); the flow style (`{privileged: true}`)
  found at the service's line at best.

## Out of scope, and why

| Idea                                                                       | Why not (for now)                                                                                                                                                                                                                                                       |
| -------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An LLM audit as a check (Cloudflare's skill, Claude Security)              | Sends the source to a model provider, gives different findings on each run (IDs and suppressions stop meaning anything), costs tokens per run. A separate, deliberate tool: milestone 8.                                                                                |
| Checking whether a leaked secret is live (as TruffleHog does)              | Means sending the secret to its provider. A leaked own secret is to rotate anyway.                                                                                                                                                                                      |
| Go, Java, Ruby                                                             | No project needs them yet. osv-scanner would make them cheaper when one does (milestone 6 chose the native audits for node).                                                                                                                                            |
| Poetry < 2 projects (dependencies only in `[tool.poetry]`)                 | Reported as not supported; a `uv.lock` or requirements file works.                                                                                                                                                                                                      |
| .NET secrets outside `.env*` (`appsettings.*.json`, user secrets) as own   | Would need a reliable rule for which values are secrets; gitleaks' generic rules already see committed ones.                                                                                                                                                            |
| The vulnerabilities of WordPress plugins and themes outside Composer       | No feed is practicable: Wordfence's free one needs each user's own account and key, revocable at any time, and its notices in every finding; WPScan's and Patchstack's need a paid or partner contract. The plugins are listed, reported as not checked (milestone 18). |
| A standalone binary or Docker image of scanboard for machines without Node | Node 22 is on every machine that runs it so far; `npx` covers the rest.                                                                                                                                                                                                 |

## Notes: ideas to evaluate, in priority order (2026-12-17)

Not milestones yet: each needs its own plan before work starts. The order weighs what an agency's projects risk
today against the cost, and puts first what runs locally and needs no one's decision. Each ends with why it's there.

### Now: small, local, closing blind spots

1. **Moving the pinned images from VS Code.** Done 2026-12-18: milestone 15. A launch or task entry that updates the
   digests scanboard pins by hand (Trivy and syft in `src/trivy.mts` and `src/sbom.mts`, Semgrep in `src/semgrep.mts`,
   SonarQube's two images in `src/sonarqube-server.mts`): find each image's latest release, check it's been out for a
   few weeks (as Dependabot waits for the dependencies), check that Docker Hub and the mirror give the same digest,
   write the new constant, and run `pnpm verify`. Dependabot can't do it: the digests are constants in TypeScript, not
   in a Dockerfile.

   _Why here:_ small, and every check depends on its scanner being current: half a day.

2. **Vendored front-end libraries.** Done 2026-12-18: milestone 16. A jQuery, Bootstrap or Moment copied into
   `wwwroot/lib`, `public/` or a theme folder is in no lockfile, so `audit` never sees it, and legacy agency sites are
   full of them. Detection as [retire.js](https://retirejs.github.io/retire.js/) does it, from its signature file
   (`jsrepository.json`) downloaded whole and cached, as the KEV catalogue is: a library and version recognised by the
   file's name, a version comment or its content, in the files git sees (not `node_modules` or build output), each
   vulnerable range with its advisory and CVEs, so KEV and EPSS apply. Nothing but that download leaves the machine (a
   row in "What leaves your machine"). To settle: a check of its own (a default one, as `iac` was: rule 2, `doctor` says
   so) or part of `audit`; how fresh the signatures are kept, and their licence; minified bundles that inline a library.

   _Why here:_ a blind spot in exactly the legacy sites an agency maintains, with known vulnerabilities in deployed
   code: 2–3 days.

3. **npm supply-chain posture.** Done 2026-12-18: milestone 17. The attacks on npm now are malicious releases of real
   packages, run by install scripts, more than old CVEs. A lockfile and settings check, deterministic and local:
   dependencies resolved from git, a tarball URL or a non-registry host; entries without `integrity`; packages with
   install scripts that run without being allowed by name (pnpm's built-dependencies lists, npm's `ignore-scripts`,
   bun's `trustedDependencies`, yarn's `enableScripts`); no minimum release age set where the package manager offers
   one. Each a finding with the setting that fixes it, in the `config` area. To settle: its own check or part of
   `audit`; the severities; what each package manager version supports (a setting it doesn't have is no finding); later,
   the same for uv.

   _Why here:_ local, deterministic, no new tool, aimed at the attacks happening now: 1–2 days.

### Next: each needs a decision first

4. **WordPress outside Composer.** Core and the inventory done 2026-12-18: milestone 18; the feed dropped 2026-12-19,
   not practicable (milestone 18, and out of scope above). Many agency sites are WordPress installed by hand or by
   its own updater, so neither
   `audit` nor `eol` sees them (milestone 4's "not done"). The core version from `wp-includes/version.php`, each
   plugin's and theme's from its header (`wp-content/plugins/<slug>/`, the theme's `style.css`), matched against a
   vulnerability feed downloaded whole, never queried per plugin (nothing about the site leaves the machine). The
   feed of [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) is a candidate: check its terms first (use
   in a tool for client work, attribution, an API key), and WPScan's for comparison. Core goes to `eol` too, if
   endoflife.date's data for WordPress fits. Plugins from outside the WordPress directory (premium ones) have no slug
   to match: reported as not checked, never as clean.

   _Why here:_ possibly the largest gap if many client sites are WordPress outside Composer; first an hour on the
   feed's terms, and a count of those sites: 3–5 days.

5. **Projects nobody runs it on: a portfolio in Dependency-Track.** The upload done 2026-12-18: milestone 19; VEX later.
   For an agency the question is "which client projects are exposed to X", and a dormant project is never scanned, so
   new advisories against it go unseen. Rather than a page of our own, an opt-in push to a self-hosted
   [Dependency-Track](https://dependencytrack.org) (OWASP, open source): it re-checks every uploaded SBOM against new
   advisories without a re-scan, answers "which projects use this package at this version", and notifies Teams, Slack or
   email itself. `scanboard sbom` already writes CycloneDX SBOMs: `scanboard sbom --upload` sends them, with the API key
   from an environment variable. Later, the suppressions as VEX, so accepted risks show as such there. The component
   list leaves the machine for a server of your own: a row in "What leaves your machine" (rule 3). It covers
   dependencies only (not eol, the image's packages without an image SBOM, or the code checks), and the server needs a
   few GB of RAM; it fits the remote-service note (10). A local `scanboard portfolio <folders…>` page from several
   `findings.json` is cheap (the renderers exist) but only as fresh as each repository's last scan. To settle: where the
   client repositories live (GitHub, Azure DevOps, GitLab), and whether a self-hosted server is acceptable.

   _Why here:_ the agency-wide answer for dependencies, once a server is accepted: 1–2 days for the upload.

6. **Scheduled runs that notify of new findings.** Done 2026-12-18: milestone 20. An opt-in workflow template, not a
   gate: on a cron, the checks whose findings change without code changes, `eol` (dates pass) and `audit` (new
   advisories; not needed with Dependency-Track), plus `image` when CI builds it. CodeQL, Semgrep, secrets and iac don't
   change on a dormant project. "New" is what scanboard already tracks (new since the check's previous run), so the
   template keeps the previous run between jobs (a CI cache); `--baseline` is for accepted findings, not this. A small
   option writing the new findings as Markdown would feed the webhook and the job summary alike. The message holds
   counts, IDs and a link, never details, and is listed in "What leaves your machine". SARIF upload to GitHub code
   scanning needs GitHub Advanced Security on private repositories; Dependabot alerts, free there, already cover
   dependencies on GitHub.

   _Why here:_ slimmer once Dependency-Track watches the dependencies (then eol and image only): a day.

### Then

7. **Licences.** Done 2026-12-18: milestone 21. A deny-list policy over the SBOM `scanboard sbom` already writes:
   `"licences": { "deny": ["GPL-*", "AGPL-*"] }`, for a proprietary client project that mustn't ship a copyleft
   dependency. Production dependencies only, SPDX expressions read as they are (`MIT OR GPL-3.0` passes), and a package
   whose lockfile records no licence reported as unknown, never as allowed. Not a security finding: kept apart as
   quality findings are, out of the exit code unless asked. To settle: where each client's policy comes from; the
   lockfiles that record no licences (pnpm's), which need the installed packages' `package.json`.

   _Why here:_ cheap over the SBOM, but only some clients need a policy: 1–2 days.

8. **Opengrep in place of Semgrep.** Settled 2026-12-18: Semgrep stays, milestone 22; the Compose rules are the next
   note. Opengrep is the open-source fork of Semgrep's engine. To compare on this repository and the samples before
   deciding:
   - where its rules come from: the `semgrep` check downloads the registry rulesets (`p/default`, `p/security-audit`…)
     at each run, under the Semgrep Rules License; whether Opengrep can use them, has its own rule set, or would need
     rules vendored with scanboard. This decides the "What leaves your machine" row and the `semgrep.configs` setting.
   - its output: the same JSON as Semgrep's (then `fromSemgrep` stays), or a converter of its own.
   - the finding IDs: a different rule ID or prefix (`check_id`) changes every `semgrep-…` ID (rule 1); either a
     breaking release, as `image` was, or a key that maps the two.
   - distribution: an official image to pin by digest, as Semgrep's is, or a binary; its Windows support.
   - coverage, run side by side on the samples: what one finds and the other doesn't, the rules Semgrep reserves to
     its Pro engine (listed as "not run" today), and GitHub Actions workflows (`p/github-actions`).
   - Docker Compose: Semgrep's Compose rules match only a file with a `version:` key, which current Compose files
     leave out. If Opengrep's rules cover them, the Compose rules of scanboard's own proposed for that (a prototype,
     not built) aren't needed.

   _Why here:_ Semgrep works today, so no pressure; the spike also settles the Compose rules: a day.

9. **Compose files without `version:`.** Done 2026-12-19: milestone 24. Neither Semgrep's registry nor Opengrep's rules check them (milestone 22),
   and Trivy has no Compose checks (milestone 12): a Compose file written to the current specification gets no finding
   from any check. Rules of scanboard's own, written from the Compose specification rather than copied from the
   registry's (whose licence forbids passing them on): a privileged service, the Docker socket mounted, the host's
   network, PID or IPC namespace, seccomp, AppArmor or SELinux turned off, capabilities added, no `no-new-privileges`.
   To settle: Semgrep rules shipped with scanboard and passed with the registry's, in `semgrep` (rule IDs under a
   `scanboard.compose` prefix, kept by tests as finding IDs are), or Rego checks for Trivy, in `iac` (milestone 12's
   "not done"); the Compose file names to read (`compose.yaml`, `docker-compose.*.yml`, `include:`d files); and
   whether a registry rule that matches a file with `version:` too reports the same line twice.

   _Why here:_ local and small, and current Compose files are unchecked today: a day.

### Later: a design discussion first

10. **A compose for a full stack: scanboard as a remote service.** scanboard in an image with CodeQL and Docker Scout
    installed, next to the scanners' and SonarQube's images, deployable as a service that scans repositories on request.
    It reopens the out-of-scope row about a Docker image of scanboard, and moves away from "a developer tool, run on
    demand" (Rules). To settle first: the CodeQL licence on a shared server (non-OSI code needs GitHub Code Security,
    licensed per user); Scout's sign-in (a Docker account on the server); how the service runs the scanners' containers
    without handing them the Docker socket; where results and suppressions live when the repository isn't local.

    _Why here:_ large, changes what scanboard is: a design discussion first.

11. **An AI check, with a skill manager (skillkit, openskills or the like) and a local Ollama, running Cloudflare's
    skills.** It revisits the out-of-scope LLM audit: a local model answers "sends the source to a model provider" and
    "costs tokens per run". What remains is the findings changing from run to run, which breaks stable IDs,
    suppressions and "fixed" (rule 1, and "no LLM inside a check" in Rules). Options to weigh: its findings kept apart
    (never in the exit code, as quality findings are), keyed on rule and file rather than the model's wording, and
    confirmed by a second run before they count.

    _Why here:_ large, and against two rules: last, after the others.
