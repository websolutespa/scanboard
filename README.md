# <img src="docs/icon.svg" alt="" width="44" align="top"> scanboard

[![npm](https://img.shields.io/npm/v/@websolutespa/scanboard)](https://www.npmjs.com/package/@websolutespa/scanboard)
[![Socket](https://badge.socket.dev/npm/package/@websolutespa/scanboard)](https://socket.dev/npm/package/@websolutespa/scanboard)
[![node](https://img.shields.io/node/v/@websolutespa/scanboard)](#requirements-and-licences)
[![MIT](https://img.shields.io/npm/l/@websolutespa/scanboard)](LICENSE)
[![verify](https://github.com/websolutespa/scanboard/actions/workflows/verify.yml/badge.svg)](https://github.com/websolutespa/scanboard/actions/workflows/verify.yml)

On-demand security checks for **Node (pnpm, npm, yarn or bun), Python, .NET, PHP (Composer) and WordPress** projects, and repositories that mix them, with or
without Docker: eight checks in parallel, **one board** of every open finding, most urgent first (what attackers are
known to exploit ahead of the rest), each with its fix. One of them, a local SonarQube, also judges **code quality**: its measures and quality findings (and CodeQL's) get
a section of their own, and never fail a run. A Claude Code skill (`scanboard-fix`) then turns the findings into tested fixes, justified
suppressions or escalations.

| Check       | Tool                                                                                                                | Looks at                                                                                                     | Finds                                                                                                                                                                                                                                          |
| ----------- | ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `audit`     | pnpm, npm, yarn or bun's audit · uv + pip-audit · `dotnet list package` · `composer audit` · retire.js's signatures | each project's lockfile or packages; a node project's install settings; JavaScript files and pages           | published advisories for the dependencies, production and dev told apart; install scripts and sources left open to a malicious release; jQuery, Bootstrap, AngularJS… copied into the repository or loaded from a CDN, which no lockfile lists |
| `eol`       | endoflife.date                                                                                                      | runtimes, frameworks, images (Dockerfiles, Compose, Kubernetes, Helm)                                        | Node, Python, PHP, .NET; Laravel, Drupal, Next.js, Django, Umbraco…; base images past (or within 90 days of) their end of life; WordPress core behind its line's latest release                                                                |
| `image`     | Docker Scout (when installed) and Trivy (in Docker)                                                                 | the built image                                                                                              | CVEs in OS packages and every npm, PyPI or NuGet package the image ships, the two scanners' findings as one list                                                                                                                               |
| `secrets`   | gitleaks                                                                                                            | git history, working tree, image                                                                             | secrets outside `.env*`: committed, in build output or logs, baked into the image                                                                                                                                                              |
| `iac`       | Trivy (in Docker)                                                                                                   | Dockerfiles, Compose files, Kubernetes manifests, Helm charts, Terraform, CloudFormation, Azure ARM, Ansible | misconfigurations: a container running as root or privileged, a public bucket, a security group open to the internet…                                                                                                                          |
| `semgrep`   | Semgrep (in Docker)                                                                                                 | the sources, Dockerfiles, GitHub Actions workflows                                                           | insecure patterns and configuration, from the registry rulesets                                                                                                                                                                                |
| `codeql`    | CodeQL                                                                                                              | the sources: JavaScript/TypeScript, Python, C# (no PHP: Semgrep covers it); GitHub Actions workflows         | vulnerable data flows: injection, unsafe file or network use, …; code quality (dead code, likely bugs) as quality findings                                                                                                                     |
| `sonarqube` | SonarQube Community Build (in Docker)                                                                               | the sources; C# and VB.NET by building the dotnet projects                                                   | code quality and security issues: reliability bugs, maintainability issues, vulnerabilities, complexity, duplication, debt                                                                                                                     |

It's a developer tool, run when you choose (before a push, after a dependency update), not a CI gate. A full run
takes as long as the slowest check: Semgrep, CodeQL or SonarQube, a few minutes. It finds known kinds of problems: a clean board
doesn't mean a secure app ([what scanboard doesn't find](#what-scanboard-doesnt-find)).

## Install

**In a Node project**, as a dev dependency (no token, no registry setup):

```bash
pnpm add -D @websolutespa/scanboard
pnpm exec scanboard init      # scanboard.json, .gitignore, "security" script, VS Code entries
pnpm exec scanboard doctor    # what each check needs on this machine
pnpm security                 # every check, one report
```

With npm: `npm i -D @websolutespa/scanboard`, then `npx scanboard init`, `npx scanboard doctor` and `npx scanboard`
(`init` writes the VS Code entries with `npx scanboard` in a project with `package-lock.json`).

The package has no runtime dependencies. In a Docker image it's only installed in the build stage with the other
dev dependencies, and never shipped if the image keeps only production dependencies or Next's standalone output.

**In any repository** (Python, .NET, PHP, or several projects without a `package.json` at the root), with Node ≥ 22 on the
machine, through npx, pinned to a version:

```bash
npx -y @websolutespa/scanboard@0.11.1 init     # the VS Code entries it writes use this same command
npx -y @websolutespa/scanboard@0.11.1 doctor
npx -y @websolutespa/scanboard@0.11.1          # every check, one report
```

`@latest` works for a quick try. Pinning keeps everyone on the same version and runs a new release only when you
choose to, after reading its changelog: `npx -y` runs whatever it downloads, without asking.

`npm i -g @websolutespa/scanboard` works too. Without the package in `node_modules`, `init` points the files'
`$schema` to the same version on unpkg. Installed as a dev dependency, they read it from `node_modules` instead, which
follows every update: `doctor` notes a `$schema` that should change (a pin left from before the dev dependency, or an
older version), with the line to use.

## Projects

scanboard finds the projects in the repository from the files git sees (so nothing git-ignored):

| Type        | A project is                                                                                                                                                               | Its `path`                                        |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `node`      | a folder with `package.json` (a workspace's packages are part of it)                                                                                                       | the folder                                        |
| `python`    | a folder with `pyproject.toml`, `uv.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt` or `setup.py`                                                                    | the folder                                        |
| `dotnet`    | a solution (`.sln`, `.slnx`), or a project file (`.csproj`, `.fsproj`, `.vbproj`) no solution covers                                                                       | the solution or project file                      |
| `php`       | a folder with `composer.json` (a Laravel app with a Vite front end is a `node` and a `php` project)                                                                        | the folder                                        |
| `wordpress` | a folder with `wp-includes/version.php`, or with plugins or themes in `wp-content/`: WordPress installed by hand or by its own updater (in Composer, it's a `php` project) | the site's folder, or a `wp-content` folder alone |

`init` writes what it finds into `scanboard.json`, so runs are predictable and the list can be edited:

```json
"projects": [
  { "type": "node", "path": "web" },
  { "type": "dotnet", "path": "api/Shop.slnx" }
]
```

A repository of `wp-content` alone (core deployed apart) has plugins and themes at its root, which detection doesn't
take for a site: list it as `{ "type": "wordpress", "path": "." }`.

Without `projects`, they're detected at each run. `doctor` lists them and warns when the repository no longer matches
the list. The projects decide which audits and CodeQL languages run, and the defaults of `areas`, `codeql.pathsIgnore`
and `semgrep.configs` (see [Configuration](#configuration)).

The repository root is the nearest folder with `scanboard.json`, else the git top level.

## Commands

```bash
scanboard                     # the configured checks (default all eight), in parallel; then the report
scanboard audit image         # some checks; the others keep their last result in the report
scanboard --build             # rebuild the images first (the image check and the image secret scan read them)
scanboard --report-only       # no scan: rewrite the report and the assessment (after editing the suppressions)
scanboard --open              # then open report.html and the assessment in the browser (with a scan or --report-only)
scanboard --fail-on high      # exit 1 only for open findings of that severity or above
scanboard --fail-on exploited # exit 1 only for the ones known to be exploited (KEV); high,exploited: for either
scanboard --save-baseline     # accept the current findings (at the end of a scan, or with --report-only)
scanboard --baseline          # exit 1 only for open findings not in the baseline
scanboard sonarqube           # SonarQube alone: code quality, and the security issues it finds
scanboard tool codeql …       # one scanner on its own, with its options (--help): gitleaks, semgrep, codeql, sonarqube
scanboard tool sonarqube --open   # SonarQube's own UI for this repository (the server left running; --stop stops it)
scanboard tool codeql --language python   # one CodeQL language: javascript, python, csharp, actions
scanboard init [--plugin | --skill]
scanboard init --schedule     # a GitHub Actions workflow: eol and audit every 7 days, what's new told
scanboard doctor
scanboard --version           # or -v
scanboard sbom [--out <folder>]   # a CycloneDX SBOM of each project's production dependencies (see SBOM)
scanboard sbom --upload           # and each sent to your Dependency-Track (see SBOM)
scanboard assessment [--open]     # the assessment for stakeholders and its CycloneDX VDR again, and open it (see Assessment)
scanboard notify [checks…] [--issue]   # what the last run found that's new, told (see Scheduled runs)
scanboard --tmp …                 # all output in the temporary folder (every command but init): the project untouched
scanboard --data-dir <folder> …   # all output in that folder instead
```

**Scanning a project without changing it:** no `init` is needed, as every setting has a default and the projects are
detected. What a run writes goes in the data folder, `.scanboard/` in the project, which must be git-ignored (Semgrep
reads the files git sees). `--tmp` puts it in the system's temporary folder instead: outside the project there's
nothing to ignore, and the project is left exactly as it was.

```sh
cd some-project
scanboard doctor --tmp
scanboard --tmp --open
```

The same in cmd, PowerShell and bash. The folder is `scanboard/<project folder name>-<6 hex>` in the temporary
folder, e.g. `%TEMP%\scanboard\some-project-3f9a2c` on Windows, `$TMPDIR/scanboard/some-project-3f9a2c` (or `/tmp/…`)
on macOS and Linux. The project folder is the repository's root, from a subfolder too, and the 6 hex digits come from
its full path: two projects with the same folder name (two clones of `web`) get a folder each. `doctor` shows it. It's
the same one at each run: it keeps what the next run compares with (new and fixed since, the baseline) and the CodeQL
databases; moving or renaming the project starts a new one. A temporary folder can be cleared, and with it that
history: a project you scan often keeps it in a folder that lasts, given with `--data-dir <folder>` (relative to where
you are).

Every command takes `--tmp` and `--data-dir` but `init`, whose `--data-dir` sets `dataDir` in the config it writes;
`SCANBOARD_DATA_DIR` does the same from the environment (CI). The scanboard-fix skill looks for findings in `dataDir`: point it to the
folder you used. `--build` still tags an image after the folder (`<folder>:latest`): the one thing outside the data
folder a run can leave.

With `init`'s script, `pnpm security <check> …` is the same as `scanboard <check> …` (with npm, `npx scanboard <check> …`:
`npm run security --build` would take `--build` as npm's own setting).

**Exit code:** `0` no open findings · `1` open findings (with `--fail-on` and `--baseline`: those they count) · `2` a
check that was asked for failed or was already running, the build failed, a usage error, or `--fail-on exploited`
couldn't tell ([below](#known-to-be-exploited-kev-and-epss)). Code quality findings
never count, and the baseline doesn't keep them. When running everything, a check whose tool is missing (no Docker, no
CodeQL CLI) is skipped; naming it makes that an error. A project that can't be audited (a missing tool, a failed
restore) doesn't fail `audit`: the others' findings are reported, and the problem shows next to the check's result.

**Before a push** (a git hook, or by hand), so the backlog doesn't block but nothing new gets in:

```bash
scanboard --report-only --save-baseline       # once, and whenever the team accepts the current findings
scanboard audit secrets --baseline --fail-on high
```

`--baseline` compares with `<dataDir>/security/baseline.json`, which changes only with `--save-baseline` (a check
that wasn't run keeps its entry). It's on this machine, not committed. Without a baseline yet, every open finding
counts.

## The report

In `<dataDir>/security/` (default `.scanboard/security/`), four views of the same results:

- **`report.html`**, to read in a browser (`--open`): filters by severity, check, area and text, kept in the URL; each
  finding's details folded under it; file links that open VS Code at the line; a button that copies a suppression
  entry (with an empty reason, to write). A check's rule that matched several places is one entry, its findings
  inside, with buttons that copy all their IDs or suppression entries; "Group by rule" (on by default) turns that off. It prints too, in light colors, every group open. Under each check's last run, a button copies the command that re-runs that check alone (`npx -y @websolutespa/scanboard@latest <check>`): paste it in a terminal, reload the page, and it follows the run. While a check runs, the page reloads itself. It is a single file that loads
  nothing from the network, and a Content-Security-Policy lets only its own style and script run: scanner output is
  always shown as text.
- **`report.md`**, the same in Markdown: the VS Code preview, a terminal, or a pull request.
- **`findings.json`**, for scripts and the skill: `open` holds the security findings, `quality` the code quality
  ones, and the sonarqube entry of `checks` its measures. A finding has the weaknesses its tool names (`cwe`:
  `["CWE-79"]`) and, for a security one, its [OWASP Top 10:2025](https://top10.owasp.org/2025/) category (`owasp`:
  `"A05:2025"`; every dependency, image and end-of-life finding is `A03:2025`, a leaked secret `A07:2025`, an infrastructure
  misconfiguration `A02:2025`). A
  vulnerability in a package has its CVEs (`cve`), and for them `kev` when it's known to be exploited and `epss`, how
  likely an exploit is ([Known to be exploited](#known-to-be-exploited-kev-and-epss)). A finding waiting for a
  person has its `escalation` ([Escalations](#escalations)).
- **`findings.sarif`**, SARIF 2.1.0 for GitHub code scanning or a SARIF viewer: open and suppressed findings (with
  the reason), the finding ID as the fingerprint. Findings with a file have a location; dependency and image findings
  don't, and GitHub shows only results with one. Code quality findings are a run of their own (tool SonarQube, rules
  tagged `quality`), so a viewer can leave them out. Rules are tagged with their weaknesses (`external/cwe/cwe-079`)
  and OWASP category (`owasp-top10-2025/a05`).

With them, at the end of each run (and of `--report-only`): `assessment.html`, `assessment.md` and
`assessment.cdx.json`, the same results as a document for stakeholders and a CycloneDX VDR
([Assessment](#assessment)).

All four cover the checks in `checks`, plus any named on the command line or still running (a check taken out
of `checks` leaves the report; its last result is kept). The first three have:

- **Checks:** what each scanned, its result, when and on which commit it last ran, and how long it took. A ⚠️ marks a
  check that ran on another state of the code. While a check runs, its row shows "⏳ running since …" and the
  report is rewritten when each check ends.
- **Open findings,** most urgent first: by severity (critical, high, medium, low, note), then what is known to be
  exploited (KEV), then by area (what the running app exposes before dev tooling: `app`, `prod-dependency`, `image`,
  `git-history`, `config`, `scripts`, `dev-dependency`, `tests`), then by how likely an exploit is (EPSS), then by
  score. Each has its location (a link when it's in the working tree), details, and the fix.
- **New and fixed:** each check compares its findings with its own previous run. New ones are marked (🆕, and a
  filter in the HTML), the checks table says "2 new · 3 fixed since …", and what's gone is listed under "Fixed since
  the previous run". `findings.json` has `"new": true` and a `fixed` list. A run where a project couldn't be audited
  says what's new but calls nothing fixed (that project's findings are missing, not fixed).
- **Code quality:** CodeQL's code-quality findings (`codeql.quality`) and, once `sonarqube` has run, its measures (maintainability, reliability and security ratings, lines of code by
  language, complexity, duplication, technical debt, test coverage from the tests' own report), the ten most complex and most duplicated files, then the open
  quality findings, laid out and filtered as the security ones. The severity tiles and "Open findings" count security only.
  SonarQube's security issues are security findings: they're on the security board and count for the exit code.
- **Each check's own output:** `<dataDir>/security/logs/<check>.log`; the tools' reports are linked from the table
  (CodeQL writes Markdown and HTML reports with data flows; Semgrep a SARIF file).

**Stable IDs** such as `codeql-1a2b3c4d` or `semgrep-286aecd8`, a hash of what identifies the finding: CodeQL's rule,
file and line-content fingerprint; Semgrep's rule, file and matched code; an audit's advisory, ecosystem and package;
an image's CVE and package (the same from Scout and from Trivy); gitleaks' fingerprint. They survive code moving around, so suppressions and commits can
refer to them.

**Secrets:** a finding never holds a secret value, only the rule, the place and gitleaks' fingerprint. An own secret
(a value from the project's `.env*` files) found in the history or the image is marked **rotate**: deleting the copy
doesn't undo the exposure, the key's owner must revoke and replace it. Such a finding can't be suppressed.

### Known to be exploited: KEV and EPSS

A severity says what an attack could do, not whether anyone attacks. Two public catalogues say that for a
vulnerability with a CVE, and `audit` and `image` add both to their findings:

- **KEV,** CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  catalogue: the CVEs with evidence of exploitation in the wild. A finding in it is marked **exploited** (🔥 in
  `report.md`), counted in a banner at the top, and comes first among the findings of its severity;
  `report.html` has a filter for them. `findings.json`: `"kev": { "cve": "CVE-2021-44228", "added": "2021-12-10",
"ransomware": true }` (`added`: the day CISA listed it; `ransomware`: used in ransomware campaigns).
- **EPSS,** FIRST's [Exploit Prediction Scoring System](https://www.first.org/epss/): for each published CVE, the
  probability that it's exploited in the next 30 days, and its percentile among all of them. Shown in a finding's
  details ("EPSS 27.9% (percentile 98)"), and the order among findings of the same severity in the same area.
  `findings.json`: `"epss": { "score": 0.27858, "percentile": 0.98173 }`, both from 0 to 1; with several CVEs, the
  highest.

Neither changes a finding's severity or its ID, nor the exit code unless asked: **`--fail-on exploited`** makes it
`1` only for the open findings in KEV, whatever their severity (a pre-push hook or a CI job that stops for what is
being attacked, not for the backlog), and `--fail-on high,exploited` for the ones that are high or above, or in KEV.
With `--baseline`, a finding in the baseline doesn't count, listed or not. A check that couldn't read KEV when it ran
(offline with no cached copy, OSV not answering for a GHSA, or a result from a version before this) leaves its
vulnerabilities untold: `--fail-on exploited` then says so and exits `2` rather than pass, until the check is run
again. Each check's entry in `findings.json` says which it was (`"kevChecked": true`).

The CVEs are the ones the tool names (`cve` in
`findings.json`), else the ones [OSV](https://osv.dev) knows the advisory's GHSA by (npm, yarn 4 and bun report
advisories without their CVE): the GHSA alone is sent, and the answer cached for 7 days. Both catalogues are downloaded
whole (KEV about 2 MB, from cisa.gov or its copy in CISA's GitHub repository; EPSS about 3 MB), so nothing about the
project leaves the machine, only when a check found a vulnerability with a CVE, and cached for a day in
`<dataDir>/security/` (`kev.json`, `epss.csv.gz`). Offline, an older copy is used and the check's target says so;
without one, the findings go without. They're what the check saw when it ran: `--report-only` downloads nothing, so
`--report-only --fail-on exploited` goes by the catalogue of the check's last run.

A vulnerability not in KEV isn't safe: the catalogue lists what CISA has evidence for, mostly in widely deployed
products, and a low EPSS is a probability, not a promise.

### Suppressions

`"suppressions"` in `scanboard.json`, committed: a finding accepted on purpose, with the reason.

```json
{
  "$schema": "./node_modules/@websolutespa/scanboard/scanboard.schema.json",
  "suppressions": [
    {
      "id": "codeql-1a2b3c4d",
      "reason": "Reads a URL from our own config file, never user input; the CLI runs only on a developer machine.",
      "expires": "2027-03-01"
    }
  ]
}
```

`reason` is required (at least a sentence); `expires` (YYYY-MM-DD) reopens the finding after that date. Entries that
no longer match a finding are listed in the report, for cleanup; an invalid entry is ignored and listed too, without
stopping the scan (`scanboard.schema.json` flags it in your editor first); a `suppressions` that isn't a list of
entries stops it, as any setting would. A gitleaks false positive can also go in
`.gitleaksignore` (its fingerprint), as usual.

### Escalations

`"escalations"` in `scanboard.json`, committed: a finding only a person can resolve, what they must do, and who.

```json
{
  "escalations": [
    {
      "id": "secrets-c7d18cb4",
      "action": "Rotate the OpenAI key: it was committed in abc1234.",
      "owner": "platform team",
      "since": "2026-12-17"
    }
  ]
}
```

`action` (at least a few words) and `since` (YYYY-MM-DD) are required, `owner` (a person, a team or a role) is
optional. An escalation accepts nothing: the finding stays open (or suppressed: a vulnerability with no fixed version
yet, accepted for now and escalated to whoever decides), and keeps counting for the exit code. It makes a pending
action visible after the session that found it: `report.html` and `report.md` mark the finding "escalated", show the
action in its details, and list every escalated finding with its owner, date and action in an Escalated section; the
terminal's summary counts them; `findings.json` gives the finding its `escalation`; the assessment lists them in
"Waiting for a person" (section 3.3); `assessment.cdx.json` puts the action in the vulnerability's analysis. An entry
whose finding is gone (fixed, or the key rotated and the copy removed) is listed in the report for cleanup, as are
invalid ones; `findings.json` has them in `escalationProblems`. The scanboard-fix skill writes them.

## Configuration

`scanboard.json` at the repository root: the settings, every one optional, the [suppressions](#suppressions) and the
[escalations](#escalations), one
file for all scanboard keeps in a repository (`scanboard.schema.json` gives your editor completion). The defaults
marked † follow the projects: below, those of a node project at the root.

| Setting                | Default                                                                    | Meaning                                                                                                                                               |
| ---------------------- | -------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `dataDir`              | `.scanboard`                                                               | git-ignored folder for all output (`security/`, `codeql/`, `gitleaks/`, `semgrep/`)                                                                   |
| `projects`             | detected                                                                   | the projects in the repository: `{ "type": "node" \| "python" \| "dotnet" \| "php" \| "wordpress", "path" }` (see Projects)                           |
| `checks`               | all eight                                                                  | what `scanboard` runs when no check is named                                                                                                          |
| `image`                | one image                                                                  | the image the image checks read, as the four settings below; or a list of them, each with its `name` (see below)                                      |
| `image.name`           | `<folder>:latest`                                                          | the image the image check and the image secret scan read, and `--build` tags; without it, `<folder>:local` (the tag before 0.7) when only that exists |
| `image.context`        | `.`                                                                        | `docker build` context for `--build`                                                                                                                  |
| `image.dockerfile`     | —                                                                          | when it isn't `<context>/Dockerfile`                                                                                                                  |
| `image.buildArgs`      | `[]`                                                                       | extra `docker build` arguments (e.g. a `--secret`)                                                                                                    |
| `imageScanners`        | `["scout", "trivy"]`                                                       | what the image check runs: `["trivy"]` leaves Docker Scout out (it sends the image's package list to Docker), `["scout"]` Trivy                       |
| `areas.app` †          | `src/`, `app/`, `pages/`, `components/`, `lib/`, `middleware.*`, `proxy.*` | path prefixes (or exact files) of the running app                                                                                                     |
| `areas.scripts` †      | `scripts/`                                                                 | developer scripts                                                                                                                                     |
| `areas.tests` †        | `test/`, `tests/`, `__tests__/`, `e2e/`                                    | tests (`*.test.*`, `*.spec.*`, `test_*.py`, `*_test.py` and `conftest.py` are tests wherever they are)                                                |
| `envFiles`             | every `.env*` in the root but examples                                     | where own secrets are read from; gitleaks then finds their values anywhere else                                                                       |
| `gitleaks.allowlists`  | `[]`                                                                       | extra paths the working-tree and image secret scans skip: content that isn't yours, false positives in build output (see below)                       |
| `semgrep.configs` †    | `p/default`, `p/security-audit`, `p/owasp-top-ten`, `p/dockerfile`         | Semgrep registry rulesets                                                                                                                             |
| `codeql.pathsIgnore` † | `node_modules`, `.next`                                                    | folders CodeQL skips (the data folder always is)                                                                                                      |
| `codeql.packCheckDays` | `14`                                                                       | how often a scan downloads the latest query packs                                                                                                     |
| `codeql.quality`       | `true`                                                                     | also run each language's code-quality suite; its findings are quality findings, never counted for the exit code                                       |
| `sonarqube.exclusions` | `[]`                                                                       | globs of tracked files SonarQube doesn't judge (vendored or generated code); git-ignored files and `node_modules` always are                          |
| `sonarqube.keepServer` | `false`                                                                    | leave SonarQube's server running after a scan (faster next scans, about 2 GiB held)                                                                   |
| `sonarqube.coverage` † | `coverage/lcov.info`                                                       | Coverage reports the tests wrote (LCOV or Cobertura XML), imported as SonarQube's coverage of any language; `[]` imports none                         |
| `licences`             | —                                                                          | the licence policy `audit` applies to the production dependencies: `{ "deny", "packages" }` (see audit)                                               |
| `dependencyTrack`      | —                                                                          | where `sbom --upload` sends the SBOMs: `{ "url", "tags", "parent" }` (see SBOM); the API key never here                                               |

For other projects, under each project's folder: **node** the same lists; **python** the whole folder as `app`
(tests matched first), `tests/` and `test/`, `.venv`, `venv` and `__pycache__` skipped by CodeQL, `p/python` added;
**dotnet** the folder as `app`, test projects' folders as `tests`, `bin` and `obj` skipped, `p/csharp` added; **php**
the whole folder as `app` (Laravel's `app/`, `routes/`, `config/`, Symfony's `src/`…), `tests/` and `test/`, `vendor`
skipped, `p/php` added; **wordpress** `wp-content/` as `app`, core (`wp-admin`, `wp-includes`), the uploads and
`node_modules` skipped by CodeQL (which reads the themes' and plugins' JavaScript), `p/php` added. A repository with
**GitHub Actions workflows** (a `.yml` or `.yaml` file in `.github/workflows`) adds `p/github-actions`, whatever its
projects. A setting in the file replaces its default.
`init` leaves `codeql` out of `checks` when no project is in a language CodeQL analyzes (a PHP-only repository) and
there's no workflow for it to read.

A typo is an error, not a silent default: an unknown setting stops every command with a message.

**Several images.** A repository with an image per app lists them in `image`, each with its own `name` (the default
one can't be shared) and, as for one, its `context`, `dockerfile` and `buildArgs`. Nothing finds them: a
Dockerfile can be a base, a test or a variant, so scanboard reads only the images listed. The Dockerfiles' `FROM`
lines are `eol`'s in any case.

```json
"image": [
  { "name": "shop-web:latest", "context": ".", "dockerfile": "src/web/Dockerfile" },
  { "name": "shop-api:latest", "context": "src/api" }
]
```

`--build` builds them one after the other (`logs/build.log`, then `build-<name>.log`); the image check and the image
secret scan read each. The same CVE in the same package of two images is one finding, its location naming both
(`shop-web:latest, shop-api:latest: apk/musl@1.2.6-r3`), as an advisory in two projects is. An image that isn't built
is left out, and the check's target says so; `scout.sarif` has a run per image, `trivy.json` becomes the list of
Trivy's reports. `--image` (repeatable) scans other images in their place.

**gitleaks allowlists.** A false positive in a file each build renames (a bundler's chunk) can't stay in
`.gitleaksignore`, whose fingerprints carry the file name. Skip it by pattern, for the rule that trips only:

```json
{
  "gitleaks": {
    "allowlists": [
      {
        "description": "Lexical's editor code, bundled by Payload: n.anchor.key read as a key",
        "files": [".next/server/chunks/[root-of-the-server]__*"],
        "rules": ["generic-api-key"]
      }
    ]
  }
}
```

`files` are globs: `*` within a name, `**` across folders, every other character literal (`[root-of-the-server]` is
a name). Each matches from any folder: `.next/server/…` also covers `.next/standalone/.next/server/…`,
`apps/web/.next/server/…` and the image's `app/.next/server/…`; a folder covers what's in it. `paths` takes regular
expressions instead (in JSON every backslash doubled), on the path as gitleaks reports it, inside the image
`<dataDir>/gitleaks/image.tar!<path>` (`image-<name>.tar` for every image after the first). `rules` limits the entry to those gitleaks rules (`RuleID` in the raw
report); without it every rule is skipped there, own secrets included, so a real key copied into those files would go
unseen. The git history is never allowlisted: whatever was committed is a finding.

## Each check

- **audit**, once per project and once for the front-end libraries the repository holds, merged into one check (the
  same advisory on the same package in two projects is one finding, a production dependency if either says so; a
  part that can't run is in the reason, and the others still count):
  - **node:** by the project's lockfile, in its folder. `pnpm-lock.yaml`: `pnpm audit --json`, with and without
    `--prod`. `package-lock.json` (or `npm-shrinkwrap.json`): `npm audit --json` (npm 7 or later), with and without
    `--omit=dev`, from the lockfile alone (no `node_modules` needed), with the installed versions read from it. The
    fix names the version, or the direct dependency to upgrade (npm's `fixAvailable`), or an override (pnpm's, or
    `overrides` in `package.json`). `yarn.lock`: the yarn the project uses (corepack and its `packageManager`, or
    a `yarnPath`): yarn 1's `yarn audit --json`, with and without `--groups dependencies optionalDependencies`;
    yarn 2 or later's `yarn npm audit --json --all --recursive`, with and without `--environment production` (yarn
    4's install state, `.yarn/install-state.gz`, is removed again unless the project had it; its telemetry is off).
    `bun.lock`: `bun audit --json` (bun 1.2.15 or later), with and without `--prod`, the installed versions and who
    pulls a package in read from `bun.lock` (from the binary `bun.lockb` they can't be: `bun install
--save-text-lockfile` writes the text one). Their fixes name the version, the direct dependency that pulls a
    package in, or a `resolutions` (yarn) or `overrides` (bun) entry. The same advisory on the same package has the
    same finding ID with any of the four.
  - **node, the install posture:** how the project is set up against the attacks on npm now, a malicious release of a
    real package run by its install script within hours of publishing. Read from the project's own files, with no
    tool and no network, so it's there even when the audit itself fails. One finding per problem and project, in
    the `config` area (rule `posture/…`, no KEV or EPSS: they aren't advisories), each with the setting that fixes it:
    - `posture/install-scripts` (medium): every dependency's install scripts run. Not with pnpm 10 or later, Yarn
      4.14 or later, npm 12 or later (only what an allowlist approves) or bun (its trusted list), unless a setting
      allows them all (`dangerouslyAllowAllBuilds`, `dangerously-allow-all-scripts`, `enableScripts: true`); with
      older ones unless `ignore-scripts`, `strict-allow-scripts` (npm 11.16+) or an allowlist stops them. The
      details list the packages `package-lock.json` says have install scripts.
    - `posture/release-age` (low): no minimum release age, where the version has one: npm 11.10+ `min-release-age`,
      pnpm 10.16+ `minimumReleaseAge` (a day by default from pnpm 11), Yarn 4.10+ `npmMinimalAgeGate` (a day by
      default from 4.15), bun 1.3+ `minimumReleaseAge`.
    - From the lockfile: `posture/git` and `posture/tarball` (medium), dependencies from git or a tarball URL;
      `posture/integrity` (medium), registry packages without an integrity hash (Yarn's packages for other
      platforms, never downloaded, excepted); `posture/registry-host` (low), packages from a host the project doesn't
      configure as a registry (in `.npmrc`, `.yarnrc`, `.yarnrc.yml` or `bunfig.toml`), one finding per host.
      One step lower (medium to low, low to note) when only dev dependencies are concerned; the location is the
      first entry's line.

    The settings are judged for the package manager's version the project declares (`packageManager`, an exact
    `devEngines.packageManager`), else the one that ran the audit; with neither, they aren't (the audit log says so).
    A setting a version doesn't have is no finding. Only the repository's files count (`.npmrc`,
    `pnpm-workspace.yaml` and pnpm 10's `pnpm` field, `.yarnrc`, `.yarnrc.yml`, `bunfig.toml`): a setting in
    your own `~/.npmrc` or an environment variable protects one machine, not every clone or CI.

  - **python:** uv makes a fully pinned list, pip-audit audits it without resolving anything
    (`--no-deps --disable-pip`). From `uv.lock`: `uv export` with all groups, and without them for production;
    from `Pipfile.lock`: its `default` and `develop` sections, read directly; from requirements files and a plain
    `pyproject.toml`: `uv pip compile` (resolved now: the target says "no lockfile"), files named like
    `requirements-dev.txt` or `requirements/test.txt` as dev. Poetry < 2 projects (dependencies only in
    `[tool.poetry]`) aren't supported.
  - **dotnet:** `dotnet restore`, then `dotnet list package --vulnerable --include-transitive --format json`: NuGet's
    severity per advisory, direct or transitive. A package is a dev dependency only when test projects alone use it
    (a test project inherits the packages of the projects it references). Restore evaluates the repository's MSBuild
    files and may need private feeds' credentials: a failure is reported as that project's problem. The .NET CLI's
    telemetry is turned off for these runs unless you set `DOTNET_CLI_TELEMETRY_OPTOUT` yourself.
  - **php:** `composer audit --format=json --locked`, from `composer.lock` alone (no `vendor/`, no PHP extensions
    needed), with Composer's plugins off (`--no-plugins`): scanboard runs no code of the repository's. The lockfile
    tells dev packages (`packages-dev`) from the others, gives the locked versions and which of `composer.json`'s
    requirements pull a package in; the fix version comes from the advisory's own constraints. Advisories without a
    GHSA (FriendsOfPHP's only) are identified by their CVE. Abandoned packages are `note` findings, with the
    replacement their maintainers suggest; a project whose Composer config sets `audit.abandoned` to `ignore` has
    none. A project with no `composer.lock` is reported as not audited.
  - **wordpress:** core's version (`wp-includes/version.php`), and each plugin's, must-use plugin's and theme's from
    its header (the plugin's main PHP file, the theme's `style.css`), read as WordPress reads them and listed in
    `audit.log`. None is checked for vulnerabilities: scanboard has no WordPress vulnerability feed (none is
    practicable: each needs every user's own account and key, or a paid contract), so the site is reported as not
    checked, never as clean (the check is skipped when it's the only project). Core's release line is checked by `eol`.
  - **front-end libraries**, the whole repository's: the ones no lockfile lists, which the audits above never see:
    a jQuery copied into `wwwroot/lib` (LibMan, or by hand), a Bootstrap in a theme folder, a bundle that inlines one,
    an AngularJS a page loads from a CDN. Recognised as [retire.js](https://retirejs.github.io/retire.js/) recognises
    them, with its signatures (Apache-2.0), which cover about 80 libraries: each library's version comment or a
    version string in its minified code, the SHA-1 of known copies, its file name (`moment-2.18.1.js`), and CDN URLs.
    The matching is retire.js's own, ported: no retire.js code runs (its `func` and `ast` signatures, which need to
    run or parse the code, are left out). An npm CDN's path (jsDelivr's `/npm/bootstrap@5.3.3/…`, unpkg's
    `/jquery@3.7.1`) names the package and its version outright, so it is read too.

    It reads the files git sees, leaving out `node_modules` (the lockfiles'), Yarn's own `.yarn/` and `.pnp.*`, the
    data folder and a WordPress site's core (`wp-admin`, `wp-includes`: the libraries WordPress bundles go with core's
    update, which `eol` checks): the content of each `.js`, `.mjs` and `.cjs` file, and the `<script src>` URLs of
    pages and templates (`.html`, `.cshtml`, `.razor`, `.php`, `.twig`, `.vue` and the like; a relative URL is the
    repository's own file, read as such). A file over 16 MB is left out and counted in the target. One finding per
    advisory of each copy: a copy is fixed or suppressed on its own. A CDN URL is one finding per advisory however
    many pages load it (`http:`, `https:` and `//` alike), listing the pages. The severity is the signatures'; the
    fix names the version that clears every advisory of that copy, as the CDN URL to point to (with its `integrity`
    hash) or the file to replace. The area is `prod-dependency` (a library a site ships), or `tests` and `scripts`
    under their folders. jQuery 1.x and 2.x get a `low` finding of their own: their end of life. CVEs get KEV and
    EPSS. The signatures are downloaded whole (about 650 KB) from retire.js's repository and cached for a day in
    `<dataDir>/security/libraries-signatures.json`, only when there's a script or a page to read; offline, an older
    copy is used and the target says so, none at all is this part's problem (the projects' audits still count). Every
    library recognised, vulnerable or not, is in `libraries.json`.

  - **licences**, with a policy in `scanboard.json`, for a client project that mustn't ship a copyleft dependency:

    ```json
    "licences": { "deny": ["GPL-*", "AGPL-*"], "packages": { "@acme/*": "our own packages, proprietary" } }
    ```

    Each project's production dependencies (the ones its lockfile resolves, dev dependencies left out; .NET's but
    the test projects') get their licence from the lockfile (`package-lock.json`, `composer.lock`), else the
    installed package (`node_modules`, a `.venv`'s metadata, the NuGet packages folder after the restore), else
    their registry: the npm registry the project's `.npmrc` names, PyPI. A registry's answer is cached for good in
    `<dataDir>/security/licences-cache.json` (a published version's licence doesn't change). The licence is read as
    an SPDX expression: `MIT OR GPL-3.0-only` passes (MIT can be chosen), `MIT AND GPL-3.0-only` doesn't, an
    exception (`WITH Classpath-exception-2.0`) is its licence's. `deny` takes SPDX identifiers, case-insensitive,
    `*` for any run of characters: `GPL-*` denies GPL-2.0-only and GPL-3.0-or-later, not LGPL-2.1-only; `*GPL*`
    all of them, and an unversioned `GPL` (PyPI's classifier). A denied licence is a `licence/denied` finding
    (high); a licence that isn't an expression (`Apache 2.0` and a few others are read as theirs), a licence file,
    or none at all is `licence/unknown` (low), never allowed. One finding per package, its versions together.
    `packages` accepts packages whatever their licence (a name, or a pattern), each with why: no finding.

    They're licence findings, kept apart as quality ones are: the report's and the assessment's Licences section,
    `licences` in findings.json, a SARIF run of their own; never counted for the exit code, the baseline or the
    security tiles. A registry unreachable leaves its packages unjudged, in the reason. Without `"licences"`, no
    licence is read. WordPress plugins and themes aren't judged.

  - **OSV** ([osv.dev](https://osv.dev)) fills what pip-audit, NuGet and Composer leave out: the severity and score of
    a Python advisory (GitHub's rating when the advisory has a GHSA, else its CVSS 3.x score) or of a Composer one
    without a rating, the fixed version of a NuGet one (the lowest above the installed version). Only advisory IDs
    are sent, never a package list; answers are cached for 7 days in `<dataDir>/security/osv-cache.json`. Offline,
    findings go without and say so. It also gives the CVE of an advisory whose tool names none (npm, yarn 4, bun),
    which KEV and EPSS go by ([Known to be exploited](#known-to-be-exploited-kev-and-epss)).
- **eol:** runtimes, frameworks and images against [endoflife.date](https://endoflife.date)'s catalogue: a
  project on Node 18, PHP 7.4, .NET 6 or Laravel 8 gets no security fixes any more, whatever its dependencies'
  advisories say. What it reads, per project:
  - runtimes: `.nvmrc`, `.node-version`, `engines.node`; `.python-version`, `requires-python`, the Pipfile's
    `python_version`, Poetry's `python`; `TargetFramework(s)` (.NET and .NET Framework); composer.json's
    `require.php` and `config.platform.php`.
  - frameworks: the project's direct dependencies the catalogue knows (Next.js, Angular, Vue, Nuxt, React, NestJS,
    Electron, Laravel, Symfony, Drupal, TYPO3, Magento, Shopware, Craft, WordPress via Composer, Django, Wagtail,
    Umbraco and more), at the version the lockfile has. A node project's workspace packages are read too
    (`workspaces` in package.json, `packages` in pnpm-workspace.yaml), at the version the root's lockfile has for
    each: in a monorepo, Next.js is in `apps/web/package.json`.
  - base images: each Dockerfile's `FROM` (`node:18-alpine`, `php:7.4-fpm`, `mcr.microsoft.com/dotnet/aspnet:6.0`,
    `nginx:1.25`), and the Alpine, Debian or Ubuntu release its tag names (`node:18-bullseye`). ARGs are filled in.
  - Compose services' images: each `image:` of `compose.yaml`, `docker-compose.yml` and their variants
    (`docker-compose.prod.yml`), the same way: `postgres:14`, `redis:6.0-alpine3.17`, `mongo:6.0`. Not a service's
    that has `build:` (its `image:` names what the build tags: its Dockerfile is read); `${TAG:-16}` gets its
    default, a variable without one leaves the image out. A development or test file's or folder's (`compose.dev.yaml`,
    `docker-compose.test.yml`) are one step lower, like a build stage. The fix names the service and says to pull.
  - Kubernetes and Helm images: each `image:` of a Kubernetes manifest (a YAML document with `apiVersion` and `kind`,
    at any depth: containers, init containers, a CronJob's), with the workload it belongs to (`Deployment web`), and
    each image of a Helm chart's values files beside its `Chart.yaml` (`values.yaml`, `values-prod.yaml`): a block's
    `repository` and `tag` (and `registry`), or an `image:` that is the whole reference. Bitnami's images, which
    charts use most (`bitnami/postgresql:13.4.0-debian-11-r0`), are their product, and the Debian their tag names. Not
    a chart's templates, nor an image templated (`{{ .Values.image.tag }}`) or a tag left empty (the chart's
    `appVersion`): their version is unknown until rendered. A file under a development or test folder or name
    (`overlays/dev/`, `values-test.yaml`) is one step lower. The fix names the workload or the values' path.
  - WordPress core: a wordpress project's `wp-includes/version.php`.

  A version that runs (`.nvmrc`, a lockfile, a tag) is checked as it is; a range a manifest allows (`"php": "^7.4"`,
  `engines: "16.x"`) only when every release it allows is past its end of life (`>=18` isn't). So is a tag that names
  only a major version when the catalogue's lines are finer (`rabbitmq:3`, `mysql:5`: lines 3.13, 5.7…), as it may
  pull any of them: `rabbitmq:3` is a finding (every 3.x line ended), `redis:7` and `mongo:7` aren't (7.2 and 7.0 are
  supported); the line named is the one whose end of life comes last (`mongo:6`: 6.0, not the rapid 6.3). Past its end
  of life `high`, ending within 90 days `low`; one step lower for a dev dependency, a test project, a build stage or a
  development Compose file. The fix names the smallest supported step and the latest (LTS lines only, for products
  that have them). One finding per product, release line and file.
  WordPress is also checked against its line's latest release: it gives every line
  from 4.7 its security fixes, but only as that line's next release (6.8.13 for 6.8), so a site on 6.8.2 lacks them
  though 6.8 has no end of life: `medium`, the rule `eol/wordpress/behind` (core in Composer too; not an image's tag,
  which follows its line). The catalogue is downloaded whole (about 3 MB) and cached for 7 days in
  `<dataDir>/security/eol-catalogue.json`; offline, an older copy is used and the target says so. What was read is in
  `eol.json`. A config whose `checks` was written before 0.6.0 doesn't list `eol`: `doctor` says so.

- **image:** Docker Scout and Trivy on each image as built, at the same time, their findings as one list: rebuild
  the images after code or Dockerfile changes (`--build`, which also pulls the newest base images). The two find
  different things: Scout reports what upstream has fixed, Trivy what the image's own distribution has a record of
  (the CVEs a distribution leaves unfixed or won't fix, too), so either can report what the other doesn't. The same
  CVE in the same package is one finding whichever found it: an OS package by its source package, as Scout names it
  (OpenSSL's CVE is one finding in `openssl`, its details naming `libssl3` and `libcrypto3`). Found by both, it has
  Trivy's title and link (Scout's pages may need a login), the distribution's severity and fixed version for an OS
  package, the higher severity and the lower fixed version for the rest. Its details say which scanner found it: an
  OS package only Scout lists is often fixed only in a newer release of the distribution.

  **Docker Scout** (`docker scout cves`) runs when its plugin is installed: it comes with Docker Desktop
  ([without it](docs/install-docker-scout.md)), and sends Docker the image's package list (below). Without the
  plugin the check runs Trivy alone and says so: a partial result, so what only Scout finds isn't counted as fixed.
  `"imageScanners": ["trivy"]` leaves Scout out on purpose (a Docker without the plugin, a CI runner, a team that
  doesn't want a Docker account involved); `["scout"]` leaves Trivy out. One scanner failing leaves the other's
  findings, and the reason; both failing is the check's error.

  **Trivy** runs from its official image, pinned to a release by digest (`aquasec/trivy:0.77.0@sha256:…`: in March
  2026 a compromised release and Docker Hub tags were published, and only digest references were safe), on a
  `docker save` export of the image: the Docker socket is never handed to a container. Its vulnerability database
  (about 150 MB to download, nearly 2 GB unpacked) lives in the Docker volume `scanboard-trivy-cache`, shared by every
  repository, and is refreshed when a day old; a run with it fresh takes seconds. The target names the OS and says
  when the distribution no longer fixes it.

  **Today's base image.** After Trivy's scan, each image whose Dockerfile scanboard knows (`image.dockerfile`, or
  `Dockerfile` in `image.context`) is compared with today's release of its base: the final stage's `FROM`
  (followed through the stages it names; `ARG` defaults filled in) is pulled for the image's platform, with your own
  registry logins, as `--build` pulls it anyway, and scanned by the same Trivy. Each finding then says which it is:
  **cleared by a rebuild** (`scanboard --build`, no change to the Dockerfile), **still in today's base** (upgrade it in
  the Dockerfile, leave what ships it out of the final stage, or move to a tag that has the fix), or **added by the
  Dockerfile's own steps**. An OS package is the base's when today's base has it; a language package (every
  `package.paths`, the files it was found in) when it's at the same place in today's base, or inside a package tree
  today's base ships (the npm of a Node.js image, `usr/local/lib/node_modules/npm/`), or, for Python, in the same
  `site-packages`; some copies the base's and some the app's, it isn't sorted. Whether today's base still has the
  advisory is Trivy's report on it, not a version comparison: a tag that has moved to a newer distribution release
  (node:22-alpine from alpine 3.20 to 3.25) is judged on that release's fixes. Found by Docker Scout only, which
  Trivy can't speak for: by version, an OS package's only when the image and today's base are on the same release.
  Tried on an image built on node 22.11 and rebuilt on today's node:22-alpine: the 76 findings it said a rebuild
  clears were gone, the 38 it said today's base still has were there.

  While a rebuild clears any, one finding per image says so at the `FROM` line: severity `note`, rule
  `image/base-refresh` ("node:26-alpine has moved on: rebuilding clears 3 of 3 vulnerabilities in shop:latest"), its
  details listing the IDs it clears, its ID keyed on the image, the Dockerfile and the `FROM` reference (not its
  digest), so it can be suppressed. A base pinned by digest gets the same, with the digest to move. Bases `FROM
scratch`, pinned by digest alone, or named by an `ARG` with no default aren't compared: the target says why, as it
  does when the pull fails; the findings then stay as the scanners give them. Not with `"imageScanners": ["scout"]`:
  it needs Trivy. Not from `docker scout recommendations`: text only, and without provenance attestations it guesses
  the base wrong.

  The reports are `trivy.json` (with several images, the list of Trivy's reports, each named after its image) and
  `scout.sarif` (a run per image). Before 0.10.0 these were two checks, `scout` and `trivy`, a project listing one:
  their IDs (`scout-…`, `trivy-…`) are now `image-…`, so suppressions and a baseline written for them must be
  written again.

- **secrets:** gitleaks on every commit of every branch, on the working tree including git-ignored files (build
  output, logs, local data), and on each image's filesystem. Besides gitleaks' rules it looks for the literal values
  of the project's secrets (variables named like `KEY`, `TOKEN`, `SECRET`, `PASSWORD` in `.env*`), which reach
  gitleaks only through an environment variable, never a file; every report is redacted. Skipped everywhere:
  third-party code (`node_modules`, Python virtual environments, the Node, Python, .NET and PHP runtimes in an image,
  `vendor/` in the image of a repository with php projects), the keys Next.js generates per build, source maps; in
  the tree also the env files themselves, Next.js's dev server and build caches (`.next/dev`, `.next/cache`,
  `.next/trace`: they hold the env values the app read, and are never deployed), the dotnet projects' `bin/` and
  `obj/`, the php projects' `vendor/`, and scanboard's own output folder (CodeQL's databases are copies of the
  sources). The own-secret rules search for the values the env files hold now: once a leaked key is rotated and its
  env file holds the new one, the old value in the history or an image is no longer reported.
- **iac:** `trivy config` on the repository, from the same pinned Trivy image as the image check, for misconfigurations in Dockerfiles, Kubernetes manifests, Helm charts, Terraform (and plans), CloudFormation,
  Azure ARM templates and Ansible: `USER` missing in a Dockerfile, a container that is privileged or runs as root, a
  bucket open to the public, a security group open to the internet. Its checks are the ones built into the image: the
  container runs with no network, the sources mounted read-only, so nothing is downloaded and the same image gives the
  same findings. It reads the files git sees (what git ignores, the data folder and `*.fixture` files, a sample's stored copy
  that nothing deploys, skipped, as `eol` skips them) and takes seconds. The
  target names the kinds of files found ("Dockerfile, Kubernetes"), or says there are none. Its findings are in the
  `config` area (`tests` under the test folders), each with Trivy's resolution and the check's page; its report is
  `iac.json`. A setting that is right for this deployment is suppressed in `"suppressions"` with the reason, not
  with a `trivy:ignore` comment. Semgrep's `p/dockerfile` reads the Dockerfiles too: some problems (a missing
  `USER`) are reported by both, each with its own ID. Trivy doesn't read GitHub Actions workflows (semgrep and codeql
  do).
  - **Compose files** have no checks in Trivy, and Semgrep's match only a file with a `version:` key, which current
    Compose files leave out. scanboard ships its own, Rego checks Trivy runs from the package's `rules/compose`
    (mounted read-only, nothing downloaded): a service that runs `privileged` (`SB-COMPOSE-0001`, high), mounts the
    Docker, Podman or containerd socket (`0002`, high), shares the host's network, PID, IPC, UTS or user namespace
    (`0003`, high), turns off seccomp, AppArmor, SELinux labels or the masked system paths (`0004`, medium), adds
    `ALL`, `SYS_ADMIN` or another capability that reaches the host (`0005`, high), or has no `no-new-privileges`
    (`0006`, low; not with `privileged`, already a finding). And what reaches past the container: a sensitive host
    path mounted (`0007`, high: the root, `/etc` but not `/etc/localtime`, `/root`, `/proc`, `/sys`, `/boot`, the
    engine's state in `/var/lib/docker`, a home's `~/.ssh`, `~/.aws`, `~/.kube`…; read-only too, said so), a port
    published on every interface of the host (no address, `0.0.0.0` or `::`, which Docker's firewall rules let
    through the host's): a database's, a queue's, a cache's or the engine API's (`0008`, medium, by the container's
    port: 5432, 3306, 6379, 27017, 9200, 5672, 2375…), any other but HTTP and HTTPS (`0009`, low). On the loopback
    (`127.0.0.1:5432:5432`, `host_ip: 127.0.0.1`) or another address, nothing. A Compose file is any YAML file with a `services` map
    that isn't a Kubernetes manifest (`rules/schemas/compose.json`), whatever its name. Each finding points at the
    setting's line, the list item's for a volume, port, capability or option, and links Docker's documentation of it; its
    ID is keyed on the setting's path (`services.web.privileged`), so lines moving keep it. A setting inherited from
    an anchor (`<<: *defaults`) is found at the service's line. Not read: `extends:` and `include:`, which Compose
    resolves from other files.
- **semgrep:** the `semgrep/semgrep` image, pinned to a release by digest as Trivy's is (`semgrep/semgrep:1.188.0@sha256:…`,
  pulled once), on the files git sees (its default ignore list also skips `test/`). The rulesets are downloaded from
  the registry at each run. The sources are mounted read-only and usage metrics are off; `semgrep scan` uploads nothing. An
  optional `SEMGREP_APP_TOKEN` (environment, `.env.local` or `.env`) signs in, which also runs the rules your account
  can use; it reaches the container by name only. Rules that need the paid Pro engine are listed as "not run".
  Semgrep doesn't read `.mts` and `.cts` files (it lists them as scanned): CodeQL does.
  With workflows in `.github/workflows`, `p/github-actions` runs too: untrusted input in a `run:` step, a
  `pull_request_target` that checks out the pull request, actions on a mutable tag.
- **codeql:** the `security-extended` suite (what GitHub's code scanning runs) for each language the projects call
  for, and its `code-quality` suite, whose findings are quality findings (`codeql.quality`: `false` turns it off):
  JavaScript/TypeScript (node), Python (python), C# (dotnet, analyzed without a build). CodeQL has no PHP: for php
  projects the check says so (its target, or why it didn't run), and Semgrep's `p/php` covers them. It reads
  the files git sees: what git ignores (build output, `coverage/`, …) goes into its `paths-ignore` with
  `codeql.pathsIgnore`, and changes there rebuild nothing. Each language has its
  database in `<dataDir>/codeql/<language>/`, rebuilt only when its sources change; the reports combine them. The
  query packs (queries and their models, not a vulnerability feed) are downloaded when missing, every
  `packCheckDays`, or with `scanboard tool codeql --update-queries`.

  **GitHub Actions workflows** are one more language (`actions`, pack `codeql/actions-queries`), analyzed when the
  repository has some, beside the projects' languages or alone (a PHP-only repository): the workflows in
  `.github/workflows` and the composite actions (`action.yml`), for code injection from untrusted input, untrusted
  checkouts in privileged workflows, missing `permissions`, and more. It takes seconds. Their findings are in the
  `config` area, with Semgrep's on the same files (the two tools often report the same line, each with its own ID).
  When the workflows' database can't be built or queried, the other languages' results still count and the check's
  line says the workflows weren't analyzed. On Windows their extractor is a PowerShell script: a CodeQL CLI unpacked
  from a downloaded zip can be stopped by the execution policy ("AuthorizationManager check failed" in the log) until
  its folder is unblocked (`Unblock-File`), which scanboard leaves to you.

  **ASP.NET Core minimal APIs:** CodeQL doesn't follow the parameters of endpoints declared in `Program.cs`'s
  top-level statements (`app.MapGet("/user", (string name) => …)` there gives no finding); the same endpoint in a
  class's method is analyzed. Keep endpoints in classes for CodeQL to see them.

  **Install the CodeQL CLI in a folder of its own**, e.g. `%LOCALAPPDATA%\codeql-home\codeql\` or
  `~/.local/share/codeql-home/codeql/`. On every command, CodeQL searches all the folders next to its own for query
  packs, recursively: unzipped straight into `%LOCALAPPDATA%`, a 1-minute scan took 28. `doctor` and the scan warn
  about it. [docs/install-codeql.md](docs/install-codeql.md) has install and upgrade scripts for Windows, Linux and
  macOS that do this.

- **sonarqube** (a default check since 0.9.1; to leave it out, list `checks` without it): code quality, and the
  security issues SonarQube finds. A local
  [SonarQube Community Build](https://www.sonarsource.com/open-source-editions/sonarqube-community-edition/) server
  from its image pinned by digest, and its scanner, downloaded from SonarSource once per repository (about 60 MB, into
  the data folder, checked against its pinned SHA-256) and run in Node.js' official image, pinned too: both run
  natively on amd64 and arm64. The server is a container of its own,
  `scanboard-sonarqube`, shared by every repository (a project each), with its data in a Docker volume; its port is
  published on 127.0.0.1 only. A scan starts it (about 30 s the first time, when it's created), scans the files git
  sees with the repository mounted read-only, waits for the server to process the analysis, reads the results and
  stops the server again unless `keepServer` is on: a scan takes a minute or two. Every issue is read. One with a
  security impact is a security finding, its severity the highest of its security impacts: it's on the security board
  and counts for the exit code, as Semgrep's and CodeQL's do (SonarQube finds many they don't). The others are quality
  findings, their severity the highest of their reliability and maintainability impacts (blocker `critical` … info
  `note`). Security hotspots aren't read: they're code to review, not issues. The rules are SonarQube's default
  "Sonar way". The admin password is random,
  kept as a label of the container; each scan uses a token of its own, revoked at the end. Docker needs about 4 GiB
  for the server and scanner at their peak, next to the other checks (`doctor` warns below 4 GB, notes below 6).
  The first scan pulls the two images (2.4 and 0.3 GB). Its quality findings are the board's Code quality section:
  IDs, suppressions, new and fixed as any finding, but never in the exit code. Suppress with a reason in
  `scanboard.json`, not with a `// NOSONAR` comment. `scanboard tool sonarqube --open` opens SonarQube's own UI on the
  project, the best way to explore duplications and complexity file by file.

  **pnpm projects on Windows** can get slightly fewer issues than on Linux: pnpm links packages in `node_modules` with
  junctions, which don't resolve inside the scanner's Linux container, so rules that need a dependency's types may stay
  silent (scanboard itself: 62 issues on Windows, 63 on Linux, and a reliability rating of C instead of D). Compare
  ratings between scans from the same system.

  **C# and VB.NET** need a build, so a repository with dotnet projects is analyzed by
  [SonarScanner for .NET](https://github.com/SonarSource/sonar-scanner-msbuild) on this machine instead, with the
  .NET SDK the project uses (its `global.json`) and its NuGet feeds. scanboard installs the scanner at a pinned
  version into the data folder (from nuget.org, once), copies the files git sees (untracked ones included, as they
  are now) into the data folder, builds each dotnet project there with the analysis, and lets the scanner analyze the
  copy's other files too: one analysis of everything, nothing written into the repository (no `bin/`, `obj/` or
  `.sonarqube/`), the copy removed after. Its Java comes from the SonarQube server. The build runs as `dotnet build`
  does (restore from the project's feeds, MSBuild targets, source generators); the projects' own Roslyn analyzers'
  warnings aren't imported. A project that doesn't build is named in the target and the others are analyzed; without
  the .NET SDK, or when none builds, the rest is scanned as in any repository and the target says C# wasn't analyzed.
  A repository of about 9,000 lines of C# and 2,000 of JavaScript in 7 projects takes about 35 s, the server
  running.

  **Coverage** comes from the tests' own report: scanboard doesn't run the tests. `sonarqube.coverage` lists the
  reports, by default each project's `coverage/lcov.info`. Two formats are read, told apart by their content: LCOV
  (Vitest, Jest, c8, nyc, coverage.py's `coverage lcov`, coverlet, ReportGenerator) and Cobertura XML (coverage.py's
  `coverage xml`, coverlet, PHPUnit's `--coverage-cobertura`). To write `coverage/lcov.info`:
  - **node:** `vitest run --coverage --coverage.reporter=lcov` (Vitest), or
    `jest --coverage --coverageReporters=lcov` (Jest)
  - **python:** `coverage run -m pytest`, then `coverage lcov -o coverage/lcov.info`
  - **php:** PHPUnit's `--coverage-cobertura coverage/cobertura.xml`, that file listed in `sonarqube.coverage`
  - **dotnet:** `dotnet test --collect "XPlat Code Coverage"`, then ReportGenerator into `coverage/`, with
    `-reporttypes:lcov` (coverlet's own report lands in a new `TestResults/<guid>/` folder each run)

  The reports are merged into one SonarQube generic coverage report, `<dataDir>/sonarqube/coverage/coverage.xml`,
  which SonarQube imports for every language. Paths become repository-relative with forward slashes (Vitest and
  coverage.py on Windows write backslashes, ReportGenerator absolute paths). Only the files git sees are kept: no
  files outside the repository, no generated code under `obj/`. Test files are left out too. A report older than
  files it covers still counts, and the Coverage measure says how many changed since: run the tests again for a
  current figure. Lines past a file's current end are dropped, because SonarQube would fail the whole analysis on
  them. Without a report, coverage is "not imported", never SonarQube's 0%.

## What scanboard doesn't find

Its checks look for what can be recognized: published advisories, end-of-life dates, leaked secrets, insecure code
patterns and the data flows CodeQL models. Flaws that depend on what the application is meant to do, they don't
find:

- **Broken authorization:** an endpoint without its permission check, one user reading another's order by changing
  an ID, a role checked only in the UI.
- **Tenant isolation:** a query without its tenant filter, a cache shared between customers.
- **Business logic:** a negative quantity, a coupon used twice, a payment step that can be skipped, two requests
  racing to spend the same balance.
- **Authentication design:** session lifetime, password reset and invitation flows, a second factor that can be
  skipped.
- **AI features:** prompt injection reaching a tool, an agent allowed more than the user it acts for.
- **What isn't in the repository:** cloud permissions, firewall and WAF rules, the production configuration and its
  secrets, the headers the hosting adds.
- **WordPress plugins' and themes' vulnerabilities:** listed, not checked, until scanboard has a feed for them (`audit`
  says so).
- **Flaws nobody has published yet,** in the dependencies or in the code; and each tool's own blind spots (CodeQL
  has no PHP and misses endpoints in `Program.cs`'s top-level statements; the image check sees the image as built,
  not the server it runs on).

For those: code review that asks these questions, tests that call each endpoint as each role (and as another
tenant), and now and then a **deep audit**, run on purpose (before a major release, when taking over a project), with
the client's agreement where the code is theirs, since these send the source to a model provider:

- **Claude Security** (Anthropic): scans a repository or a change with agents, has each finding checked by others
  that try to disprove it, and can suggest patches. As a Claude Code plugin (`/claude-security`) or hosted on
  claude.ai.
- **Cloudflare's [security-audit skill](https://github.com/cloudflare/security-audit-skill)**, for a coding agent:
  reconnaissance, hunters assigned from a coverage ledger, a fresh agent to disprove each candidate; it writes
  `findings.json` and a report.

They aren't scanboard checks, on purpose: scanboard keeps the source on the machine, and its finding IDs and
suppressions assume the same code gives the same findings, while an LLM audit finds different things on each run
(Cloudflare notes that one run finds about half of what repeated runs do), and costs tokens every time. Fix what an
audit confirms as scanboard's findings are fixed: one root cause per commit, with a test that fails before the fix.

## Assessment

With the reports, every run writes a vulnerability assessment report for the people who don't read `report.html`:
owners, clients, auditors. It's `<dataDir>/security/assessment.html`, one A4 page to read, print or save as PDF from
the browser, and `assessment.md`, the same in Markdown (pandoc turns it into a Word document). Everything in it is
generated from `findings.json`, once the run has written it: at the end of a scan (of all the checks or some) and of
`--report-only`, not while checks are still running.

`scanboard assessment` writes it again from the last results, without running a check, and `scanboard assessment
--open` opens it in the browser. `scanboard --open` opens it too, in a tab next to `report.html`.

It follows the structure the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
suggests for reports:

1. **Introduction:** document control, contents, scope (repository, commit, projects, image, each check with its
   tool and what it examined), limitations (checks that didn't complete, what automated checks don't find), timeline,
   disclaimer.
2. **Executive summary:** the overall risk (the highest open finding in what runs in production; development tooling
   alone makes it low at most), the counts by risk, what is known to be exploited, what an update alone fixes, secrets to rotate, what changed since
   the previous scan, and the five most urgent recommendations. A rebuild on today's base image (the `image`
   check, in [Each check](#each-check)) is one of them while it clears anything, ranked as the most urgent finding it
   clears; the vulnerabilities it clears entirely aren't listed again.
3. **Findings:** a summary table, then each vulnerability in detail: risk (and CVSS score), whether it's known to be
   exploited (KEV) and how likely an exploit is (EPSS), OWASP Top 10:2025 category, weakness (CWE), where,
   description, remediation, and each finding with its scanboard ID. A vulnerability
   is one component and its advisories, or one rule and the places it matched; its reference (`F-01`) is the
   document's. Then what waits for a person (the escalations: action, owner, since), the accepted risks (the
   suppressions, with their reason and expiry) and what was resolved since the previous scan.
4. **Code quality,** when it was measured: SonarQube's measures and the count of quality findings.
5. **Appendices:** methodology (each check), the risk scale, OWASP Top 10:2025 coverage, the result files.

The risk is each tool's own rating (Critical to Informational, CVSS where the advisory has a score): scanboard doesn't
assess likelihood and impact separately, and the report says so. SonarQube's findings have no CWE yet, so they aren't
in an OWASP category. Suppressions edited after the last scan aren't in `findings.json`: `scanboard --report-only`
applies them and writes the assessment again; `scanboard assessment` alone doesn't, and says when `scanboard.json` is
newer than the results.

With the report, `assessment.cdx.json`: its vulnerable components (dependencies, image packages, end-of-life packages)
and their vulnerabilities as a [CycloneDX 1.6](https://cyclonedx.org/capabilities/vdr/) vulnerability disclosure
report (VDR), for Dependency-Track and other supply-chain tools. Each component once, by its package URL, at each
version installed; each finding a vulnerability with its advisory (its CVEs as references), the tool's rating and
score, CWEs, the fix and the component it affects (and scanboard's ID, check, area, OWASP category, KEV listing and
EPSS as properties). Its analysis says what was
done about it: an open finding is `in_triage` (response `update` when a fixed version exists), an accepted one
`will_not_fix` with the suppression's reason and expiry; an escalated one has the action, owner and date in its detail. Findings in the code aren't components: they're in
`findings.sarif`. It describes only what's vulnerable; `scanboard sbom` lists every component.

## SBOM

`scanboard sbom` writes a [CycloneDX](https://cyclonedx.org) 1.6 SBOM of each project's production dependencies, from
its lockfile: `<dataDir>/sbom/<type>-<folder>.cdx.json` (`node-root.cdx.json`, `dotnet-api-Shop.slnx.cdx.json`), or
in `--out`. It's what the EU Cyber Resilience Act asks makers to keep for each release. Not a check: it finds nothing,
and it isn't in the report.

- **node, python, php:** [syft](https://github.com/anchore/syft) (Apache-2.0) from its image, pinned by digest
  (`anchore/syft:v1.57.2@sha256:…`), with only the cataloger of the project's lockfile (`package-lock.json`,
  `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`; `uv.lock`, `Pipfile.lock`, `poetry.lock`, requirements files;
  `composer.lock`), and no network (`--network none`): what the lockfile says, nothing looked up. `node_modules`,
  `vendor/` and virtual environments are skipped. Dev dependencies are left out, and what only they pull in: syft
  does it for `package-lock.json` and Composer; scanboard for the other node lockfiles, from the project's production
  dependencies through the lockfile's graph (yarn's from each workspace's `package.json`, since `yarn.lock` doesn't
  tell them apart), and for Python from uv's production export (`uv export --no-default-groups`, so uv is needed with
  `uv.lock`), Pipfile.lock's `default` section, or the requirements files that aren't dev ones. From the binary
  `bun.lockb` they can't be told apart: the SBOM says so. Requirements files
  give only their pinned (`==`) entries, without the packages they pull in: lock the project for a complete SBOM.
- **dotnet:** `dotnet restore`, then `dotnet list package --include-transitive`: every package the build resolves, in
  any target framework, test projects left out.
- **wordpress:** core (WordPress's CPE, and a generic package URL: there's no package type for WordPress) and each
  plugin, must-use plugin and theme by its slug, at its header's version, with its kind and file as properties.

Each SBOM names the project as its subject (`metadata.component`: the name and version from `package.json`,
`composer.json` or `pyproject.toml`, else the folder's), lists the packages with their package URLs (and the licences
the lockfile records), and starts the dependency graph at the project's direct dependencies. For .NET the graph stops
there: the package list doesn't say which package pulls which. Exit code 0, or 2 when a project's SBOM couldn't be
written (the others still are).

**Dependency-Track.** `--upload` also sends each SBOM to a [Dependency-Track](https://dependencytrack.org) server of
your own (OWASP, Apache-2.0; 4.11 or later, 5.x included), which checks them again against each new advisory without
another scan: the portfolio of every project, dormant ones too, and "which projects use this package". Where:

```json
"dependencyTrack": { "url": "https://dtrack.example.com", "tags": ["client-acme"], "parent": "Acme" }
```

- `url`: the API server's address (in the bundled image, the same as the UI's). Plain http works, and `doctor`
  warns of it for any host but localhost: the key and the SBOMs would cross the network unencrypted.
- `tags`: added to `scanboard` on every project the upload creates, to find a client's projects there.
- `parent`: an existing project to nest them under (a client, a product); the upload fails if there's none by that
  name.

The API key is `DEPENDENCYTRACK_API_KEY`, from the environment, `.env.local` or `.env` (as `SEMGREP_APP_TOKEN`),
never `scanboard.json`: a team's key, with the `BOM_UPLOAD` and `PROJECT_CREATION_UPLOAD` permissions. Each SBOM is
a project named after the repository's folder (`shop`), with the project's type and folder when there are several
(`shop · node web`, `shop · dotnet api/Shop.slnx`), versioned by the git branch; the default branch (origin's
`HEAD`, else `main` or `master`) is marked as the latest version. The setting, the key and a branch are checked
before any SBOM is made; each upload is then followed until the server has processed it (a minute at most, then it
goes on there). An SBOM the server refuses is said for that project, with why, and the exit code is 2; the SBOM is
still written. `doctor` asks the server its version, and says whether the key is set and where.

## Scheduled runs

A project nobody works on is never scanned, yet its findings change: runtimes reach their end of life, advisories are
published against the dependencies it locks. `scanboard init --schedule` writes a GitHub Actions workflow,
`.github/workflows/scanboard-schedule.yml`, that runs `eol` and `audit` every 7 days and tells what's new since
the run before. The other checks find nothing new without a code change. It's not a gate: findings never fail it.

- **What's told:** the open findings new since the previous run (suppressions apply), and a check that couldn't run,
  which is never silence. A first run, or one after the previous results expired, has nothing to compare with and
  says so. A run with nothing new and every check done tells nothing.
- **Where:** a GitHub issue, `scanboard: new findings`, opened at the first run with something to tell, then commented
  while it stays open (a comment notifies whoever watches the issue or the repository). Closing it means "handled": the
  next new findings open another. The issue is labelled `scanboard`, and only a labelled one is commented: anyone can
  open an issue in a public repository, but only its people can label one. The issue and the job summary list each
  finding's title and location, which anyone who can read the repository could find in it anyway. With the
  `SCANBOARD_WEBHOOK_URL` secret, a [Teams
  workflow](https://support.microsoft.com/en-us/workflows/send-messages-in-teams-using-incoming-webhooks) or a Slack
  incoming webhook also gets the counts, the IDs and the run's link, never a title: the message goes to another service.
  Any other URL gets the same as JSON.
- **How often:** `SCANBOARD_EVERY_DAYS`, a repository variable (Settings > Secrets and variables > Actions >
  Variables), 7 without it. The cron fires daily, at a minute taken from the repository's name, and a first job of a
  few seconds decides whether the days have passed. Actions > scanboard schedule > Run workflow runs it now.
- **The previous run:** each check's results are kept as an artifact for 90 days, and a run fetches the newest one.
  A run that couldn't notify keeps nothing, so the next one tells the same findings again.
- **The tools:** the workflow sets up those the projects' audits need when it's written: corepack (pnpm, yarn), bun,
  uv, the .NET SDK (`global.json`'s when there is one), PHP with Composer. Actions are pinned to commit SHAs and
  scanboard to the version that wrote it. Run `init --schedule` again after deleting it to update it. A project whose
  audit needs a private registry or feed needs its credentials added to the workflow, as for its own CI.

`scanboard notify` is the part that tells, after the checks: run locally, it prints the Markdown.
`scanboard notify eol audit` is about those checks only; `--issue` needs `GITHUB_TOKEN` (with `issues: write`) and
`GITHUB_REPOSITORY`, which Actions sets. Exit code `0` told, or nothing to tell · `2` no results, or a notification
couldn't be sent. In a public repository, the issue, the job summary and the artifacts are public too, and GitHub turns
a schedule off after 60 days without activity.

## The skill: scanboard-fix

A Claude Code skill that works through the report: triage, then one verified commit per root cause (with a test),
suppressions with real reasons, escalations for what only a person can decide (rotating a key, accepting a risk). It
never pushes, never weakens a check, never reads a secret.

- **As a plugin** (updates with this repository): `scanboard init --plugin` declares it in the project's
  `.claude/settings.json`; then, once per machine, `claude plugin install scanboard@scanboard --scope project`. Or
  by hand: `/plugin marketplace add websolutespa/scanboard`, `/plugin install scanboard@scanboard`.
- **As a copy:** `scanboard init --skill` copies it, with its reference files, to `.claude/skills/scanboard-fix/`
  (re-run after updating).

Then `/scanboard-fix`, optionally with finding IDs, a check name or a minimum severity, checks to leave out (`-secrets`,
or `skip secrets`) and instructions in words: `/scanboard-fix critical -secrets`, or `/scanboard-fix resolve only
critical, skip gitleaks`. They narrow the work, never relax the skill's rules; a secret to rotate that they leave out
is still listed in its summary. `/scanboard-fix plan` (with the others, or alone) stops at the triage table: each
finding's decision, why, and the change it would make, with no branch, edit, commit or re-run.

For a dependency finding, the triage records whether the package is imported by the project's code at all (and the
vulnerable function called, when the advisory names one): that ranks the work and is quoted in a suppression's reason,
but never closes a finding alone. What it escalates goes in [`"escalations"`](#escalations), so the report and the
assessment keep showing it until someone acts. The per-ecosystem recipes (pnpm, npm, yarn, bun, PyPI, NuGet,
Composer) and the code quality ones are reference files the skill reads only when a finding needs them.

## What leaves your machine

scanboard has no telemetry, and the source code never leaves the machine: the scans run locally. What the checks send
is package names and versions, advisory IDs, and Scout's package identifiers (Trivy's are none: it downloads its
database and matches locally). The KEV and EPSS catalogues are downloaded whole.

| Check                        | Sends                                                                                                                                                                                                                      | To                                                                                                                            |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `audit`, node                | each dependency's name and version (`pnpm audit`, `npm audit`, `yarn audit` or `yarn npm audit`, `bun audit`); yarn 2+'s telemetry off                                                                                     | the npm registry the package manager uses                                                                                     |
| `audit`, python              | package names and versions (uv resolving requirements files or `pyproject.toml`; pip-audit's vulnerability lookup)                                                                                                         | PyPI, or the index uv is configured with                                                                                      |
| `audit`, dotnet              | package names and versions (`dotnet restore`, `dotnet list package --vulnerable`); .NET's telemetry off                                                                                                                    | the NuGet feeds the projects use                                                                                              |
| `audit`, php                 | package names (`composer audit` asks for their advisories and matches the locked versions itself)                                                                                                                          | Packagist, or the Composer repositories configured                                                                            |
| `audit`, python, dotnet, php | advisory IDs only, never a package list, to fill in severities and fixed versions (cached 7 days)                                                                                                                          | [OSV](https://osv.dev)                                                                                                        |
| `audit`, `image`             | advisory IDs only (the GHSA of a finding whose tool names no CVE: npm, yarn 4, bun, some image packages), to find its CVE (cached 7 days)                                                                                  | [OSV](https://osv.dev)                                                                                                        |
| `audit`, `image`             | nothing about the project: the KEV and EPSS catalogues are downloaded whole, once a day, when a finding has a CVE                                                                                                          | cisa.gov (or raw.githubusercontent.com, CISA's copy); epss.empiricalsecurity.com (FIRST's EPSS)                               |
| `audit`, wordpress           | nothing: core, plugins and themes are read locally, and not checked yet                                                                                                                                                    |
| `audit`, licences            | with a `"licences"` policy, the name and version of each production dependency whose licence the lockfile and the installed packages don't give (once: answers are cached)                                                 | the npm registry the project's `.npmrc` names; PyPI                                                                           |
| `audit`, front-end libraries | nothing about the project: the whole signature file is downloaded                                                                                                                                                          |
| `eol`                        | nothing about the project: the whole catalogue is downloaded                                                                                                                                                               | endoflife.date                                                                                                                |
| `image`, Docker Scout        | the image's package identifiers (PURLs) and layer digests, not the image; Docker [doesn't keep them](https://docs.docker.com/scout/deep-dive/data-handling/) after a local analysis; not with `"imageScanners": ["trivy"]` | Docker Scout                                                                                                                  |
| `image`, Trivy               | nothing about the image: the vulnerability database is downloaded; telemetry and the version check off                                                                                                                     | mirror.gcr.io or ghcr.io; Docker Hub for its image                                                                            |
| `image`, today's base        | the name of each image's base (its `FROM`), pulled as `docker pull` does, with your registry logins                                                                                                                        | the base image's registry (Docker Hub, mcr.microsoft.com…)                                                                    |
| `iac`                        | nothing: the container has no network, its checks are built into the image                                                                                                                                                 | Docker Hub for Trivy's image                                                                                                  |
| `secrets`                    | nothing: gitleaks reads the git history, the working tree and an export of the image locally                                                                                                                               |                                                                                                                               |
| `semgrep`                    | the rulesets' names, to download them (and the sign-in, with `SEMGREP_APP_TOKEN`); `semgrep scan` uploads no code and no results, and its metrics are off                                                                  | semgrep.dev; Docker Hub for the `semgrep/semgrep` image                                                                       |
| `codeql`                     | nothing about the code: the query packs are downloaded                                                                                                                                                                     | GitHub's container registry (ghcr.io)                                                                                         |
| `sonarqube`                  | nothing: the server and the scanner run locally, with telemetry and the update centre off; with dotnet projects, their build's restore (as for `audit`)                                                                    | Docker Hub for the two images; binaries.sonarsource.com for the scanner; nuget.org for SonarScanner for .NET; the NuGet feeds |
| `assessment`                 | nothing: it reads `findings.json`                                                                                                                                                                                          | nothing                                                                                                                       |
| `sbom`                       | nothing: syft runs without network; for dotnet projects, the restore (as for `audit`)                                                                                                                                      | Docker Hub for syft's image; the NuGet feeds                                                                                  |
| `init --schedule`            | the scheduled run happens on GitHub's runners, with the repository checked out there, as any CI job; the audits send what they send on this machine                                                                        | GitHub; the registries, as for `audit`                                                                                        |
| `notify --issue`             | the new findings (title, location, severity, ID), the failed checks and their reasons, in an issue or a comment                                                                                                            | the repository's own GitHub                                                                                                   |
| `notify`, webhook            | counts by severity, the new findings' IDs, the failed checks' names, the repository's name and branch, the run's link                                                                                                      | the host in `SCANBOARD_WEBHOOK_URL` (Teams, Slack, yours)                                                                     |
| `sbom --upload`              | each SBOM: the components' names, versions, package URLs and licences, the project's name and the git branch, with the API key; `doctor` asks the server's version                                                         | the Dependency-Track server in `dependencyTrack.url`, your own                                                                |

Also: npx downloads scanboard from npm; `--build` pulls the Dockerfile's base images (`docker build --pull`); without
the package in `node_modules`, `init` points the files' `$schema` to unpkg, which your editor fetches. The report is
written locally, and the HTML report loads nothing from the network.

## Requirements and licences

| Tool                              | Needed for                                                                                                                                                       | Licence / cost                                                                                            |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Node ≥ 22, git                    | everything                                                                                                                                                       | free                                                                                                      |
| pnpm, npm ≥ 7, yarn, bun ≥ 1.2.15 | audit of node projects (whichever the lockfile belongs to; yarn 2+ through corepack)                                                                             | free                                                                                                      |
| uv, pip-audit                     | audit of python projects (uv also for the SBOM of one with `uv.lock`)                                                                                            | free (MIT / Apache-2.0); e.g. `pipx install uv pip-audit`                                                 |
| syft                              | `sbom` of node, python and php projects (run from its image: nothing to install)                                                                                 | free (Apache-2.0)                                                                                         |
| .NET SDK ≥ 8                      | audit of dotnet projects; sonarqube's C# and VB.NET (it builds them)                                                                                             | free (MIT)                                                                                                |
| Composer ≥ 2.6                    | audit of php projects (with PHP, which it runs on)                                                                                                               | free (MIT)                                                                                                |
| Docker                            | image, iac, semgrep, sonarqube, the image secret scan                                                                                                            | Docker Desktop needs a paid subscription for commercial use in larger companies; check yours covers Scout |
| Trivy                             | image, iac (run from its image: nothing to install)                                                                                                              | free (Apache-2.0)                                                                                         |
| retire.js's signatures            | audit's front-end libraries (downloaded: nothing to install)                                                                                                     | free (Apache-2.0)                                                                                         |
| gitleaks                          | secrets                                                                                                                                                          | MIT                                                                                                       |
| Semgrep                           | semgrep                                                                                                                                                          | CLI and community registry rules free; Pro rules and engine paid                                          |
| CodeQL CLI                        | codeql                                                                                                                                                           | free only for open-source code; **anything else needs GitHub Code Security** (see below)                  |
| SonarQube Community Build         | sonarqube (run from its image, the scanner downloaded by scanboard: nothing to install; for C#, SonarScanner for .NET, installed by scanboard, and the .NET SDK) | free for any code (LGPL-3.0)                                                                              |

Without a tool, its check (or that project's audit) is skipped, and `doctor` says what's missing. To install or upgrade
the CodeQL CLI: [docs/install-codeql.md](docs/install-codeql.md); Docker Scout, without Docker Desktop or newer than
its: [docs/install-docker-scout.md](docs/install-docker-scout.md).

**CodeQL's terms** (`codeql --license`) are between you and GitHub; scanboard doesn't ship CodeQL. Without a GitHub
Code Security licence (formerly Advanced Security), CodeQL may only analyze code released under an OSI-approved licence
(a public repository with no licence isn't), and automated runs (CI, CD, schedules) only of such code hosted on
GitHub.com. It's licensed per user. For client, company or private code without that licence, leave it out:
`"checks": ["audit", "image", "secrets", "semgrep"]`. `doctor` reminds you whenever `codeql` is in the checks.

## Developing scanboard

```bash
pnpm install
pnpm verify                        # typecheck, Prettier, tests
pnpm test:coverage                 # the tests with V8 coverage: summary here, coverage/index.html, coverage/lcov.info
pnpm dev doctor                    # the CLI from source, on this repository (pnpm dev <check> …)
pnpm scan                          # the same, then the report in the browser
pnpm build                         # dist/
pnpm fixtures python-uv            # a sample project, ready to scan: node-npm, python-uv, python-requirements, dotnet-sln, php-composer, mixed, iac, images
pnpm e2e:audit                     # after pnpm build: the audit check on the node-npm, mixed and php-composer samples (needs npm, pnpm, .NET SDK, Composer); eol on images
pnpm pins                          # the pinned scanners (Trivy, syft, Semgrep, SonarQube, its scanners) and Node.js against their releases
pnpm pins --write                  # move the ready ones, then pnpm verify (also as VS Code tasks and launch entries: "pins: …")
```

The scanners run from images pinned by digest, constants in `src/` that Dependabot can't read. `pnpm pins` checks them:
a release is ready when it's the highest out for two weeks (`--min-age <days>`), its image is on Docker Hub, and the
project's second registry (ghcr.io for Trivy and syft, Amazon's public copy of Docker's official images for SonarQube)
gives the same digest. The pinned version's tag pointing to another digest is an alarm, and that scanner doesn't move
(SonarQube excepted: Docker rebuilds its official images under the same tag); so is a pinned digest the registry no
longer has. It also moves Node.js, pinned to the patch in the Dockerfile's two stages and in `.nvmrc`, one version
in all three (a test fails when they differ): to the newest release of the same major out two weeks, once Docker Hub
has its `-alpine` image; another major is yours to choose. `--write` writes the constants and the README's examples,
runs Prettier and `pnpm verify`, and prints a line for the CHANGELOG; it commits nothing. Exit code: 0 nothing to
move, 1 something to move (or verify failed), 2 an alarm or a registry that didn't answer.

The samples in `test/fixtures/` have deliberately old packages and vulnerable code. Their manifests, lockfiles and
Dockerfiles are stored as `*.fixture`, so that no tool counts them in this repository (Dependabot, scanboard's own
detection and `eol`), and the key the `mixed` sample leaks is generated when it's assembled: `pnpm fixtures <name>`
restores the real names, writes the key, and makes a git repository of its own in the OS temp folder
(`scanboard-fixtures/scanboard-fixture-<name>`), to scan with `node <here>/dist/cli.mjs`. Two have a Dockerfile, for
the image checks (`--build`, then `eol`, `image`, `secrets`): `node-npm` on an end-of-life Node.js running
as root, with a right `.dockerignore`; `mixed` without one, so its `.env.local` and `.git` ship in the image with the
key. The image is named after the folder: `scanboard-fixture-node-npm:latest`. `iac` is a deployment, not an app: a
Kubernetes manifest, a Helm chart, Terraform for AWS and a Compose file, all deliberately insecure, for the `iac`
check (about 70 findings; none in the Compose file, which Trivy doesn't read). The outputs recorded from the real tools, which the
converters are tested on, are in `test/samples/`.

**On another project, before publishing:** scanboard scans the folder it starts in, so run the source from there:

```bash
cd ../my-project
npx tsx ../scanboard/src/cli.mts secrets --open     # one check; no check names: all of them, as `scanboard` does
```

Or put your build in place of the installed `scanboard` command (pnpm 12, where `pnpm link --global` is gone):

```bash
pnpm build && pnpm add -g link:$PWD           # here; pnpm build again after each change: the command runs dist/
pnpm add -g @websolutespa/scanboard           # back to the published one
```

Finding IDs are a public API (suppressions refer to them): a change to how one is computed is a major version. A test
pins the IDs each converter computes.

**The icon** is websolute's cyan disc with a shield holding a board's bars: `src/icon.mts` (the report's favicon,
inline), `docs/icon.svg` its copy (a test keeps them the same). `docs/social-preview.png` is the repository's GitHub
social preview (Settings > General > Social preview), rendered from `docs/social-preview.html` with the command in its
first lines.

**CI** (`.github/workflows/verify.yml`): every push to `main`, and every Monday (what changes then is upstream: the
registries' answers, the package managers), runs `pnpm verify` on Linux, Windows and macOS, on Node 22 and the current
release, and `pnpm e2e:audit` on Linux and Windows. Dependabot (`.github/dependabot.yml`) proposes the updates of the
dev dependencies, the Actions' pinned commits and the Dockerfile's base image, weekly and grouped, each release two
weeks after it came out. The scanners' images (Semgrep, Trivy, syft, SonarQube) are pinned by digest in `src/` and
moved by hand, as `src/trivy.mts` says. Reporting a vulnerability in scanboard itself: [SECURITY.md](SECURITY.md). **Releases** are published by
`.github/workflows/publish.yml`, started by hand from `main` once the version is bumped: the same checks, then
`npm stage publish` through npm's trusted publishing, with provenance (no npm token stored in GitHub). The version
goes live when a maintainer approves it with 2FA (`npm stage list @websolutespa/scanboard`, then
`npm stage approve <id>`, or on npmjs.com).

## Licence

MIT
