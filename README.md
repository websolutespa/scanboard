# <img src="docs/icon.svg" alt="" width="44" align="top"> scanboard

[![npm](https://img.shields.io/npm/v/@websolutespa/scanboard)](https://www.npmjs.com/package/@websolutespa/scanboard)
[![Socket](https://badge.socket.dev/npm/package/@websolutespa/scanboard)](https://socket.dev/npm/package/@websolutespa/scanboard)
[![node](https://img.shields.io/node/v/@websolutespa/scanboard)](#requirements-and-licences)
[![MIT](https://img.shields.io/npm/l/@websolutespa/scanboard)](LICENSE)
[![verify](https://github.com/websolutespa/scanboard/actions/workflows/verify.yml/badge.svg)](https://github.com/websolutespa/scanboard/actions/workflows/verify.yml)

On-demand security checks for **Node (pnpm, npm, yarn or bun), Python, .NET and PHP (Composer)** projects, and repositories that mix them, with or
without Docker: seven checks in parallel, **one board** of every open finding, most urgent first, each with its
fix. One of them, a local SonarQube, also judges **code quality**: its measures and quality findings (and CodeQL's) get
a section of their own, and never fail a run. A Claude Code skill (`scanboard-fix`) then turns the findings into tested fixes, justified
suppressions or escalations.

| Check       | Tool                                                                                       | Looks at                                                                   | Finds                                                                                                                          |
| ----------- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `audit`     | pnpm, npm, yarn or bun's audit · uv + pip-audit · `dotnet list package` · `composer audit` | each project's lockfile or packages                                        | published advisories for the dependencies, production and dev told apart                                                       |
| `eol`       | endoflife.date                                                                             | runtimes, frameworks, base images                                          | Node, Python, PHP, .NET; Laravel, Drupal, Next.js, Django, Umbraco…; base images past (or within 90 days of) their end of life |
| `scout`     | Docker Scout                                                                               | the built image                                                            | CVEs in OS packages and every npm, PyPI or NuGet package the image ships                                                       |
| `trivy`     | Trivy (in Docker)                                                                          | the built image                                                            | the same as `scout`, free and without a Docker account: the alternative a project chooses in `checks`                          |
| `secrets`   | gitleaks                                                                                   | git history, working tree, image                                           | secrets outside `.env*`: committed, in build output or logs, baked into the image                                              |
| `semgrep`   | Semgrep (in Docker)                                                                        | the sources, Dockerfiles                                                   | insecure patterns and configuration, from the registry rulesets                                                                |
| `codeql`    | CodeQL                                                                                     | the sources: JavaScript/TypeScript, Python, C# (no PHP: Semgrep covers it) | vulnerable data flows: injection, unsafe file or network use, …; code quality (dead code, likely bugs) as quality findings     |
| `sonarqube` | SonarQube Community Build (in Docker)                                                      | the sources; C# and VB.NET by building the dotnet projects                 | code quality and security issues: reliability bugs, maintainability issues, vulnerabilities, complexity, duplication, debt     |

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
npx -y @websolutespa/scanboard@0.9.2 init     # the VS Code entries it writes use this same command
npx -y @websolutespa/scanboard@0.9.2 doctor
npx -y @websolutespa/scanboard@0.9.2          # every check, one report
```

`@latest` works for a quick try. Pinning keeps everyone on the same version and runs a new release only when you
choose to, after reading its changelog: `npx -y` runs whatever it downloads, without asking.

`npm i -g @websolutespa/scanboard` works too. Without the package in `node_modules`, `init` points the files'
`$schema` to the same version on unpkg. Installed as a dev dependency, they read it from `node_modules` instead, which
follows every update: `doctor` notes a `$schema` that should change (a pin left from before the dev dependency, or an
older version), with the line to use.

## Projects

scanboard finds the projects in the repository from the files git sees (so nothing git-ignored):

| Type     | A project is                                                                                            | Its `path`                   |
| -------- | ------------------------------------------------------------------------------------------------------- | ---------------------------- |
| `node`   | a folder with `package.json` (a workspace's packages are part of it)                                    | the folder                   |
| `python` | a folder with `pyproject.toml`, `uv.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt` or `setup.py` | the folder                   |
| `dotnet` | a solution (`.sln`, `.slnx`), or a project file (`.csproj`, `.fsproj`, `.vbproj`) no solution covers    | the solution or project file |
| `php`    | a folder with `composer.json` (a Laravel app with a Vite front end is a `node` and a `php` project)     | the folder                   |

`init` writes what it finds into `scanboard.json`, so runs are predictable and the list can be edited:

```json
"projects": [
  { "type": "node", "path": "web" },
  { "type": "dotnet", "path": "api/Shop.slnx" }
]
```

Without `projects`, they're detected at each run. `doctor` lists them and warns when the repository no longer matches
the list. The projects decide which audits and CodeQL languages run, and the defaults of `areas`, `codeql.pathsIgnore`
and `semgrep.configs` (see [Configuration](#configuration)).

The repository root is the nearest folder with `scanboard.json`, else the git top level.

## Commands

```bash
scanboard                     # the configured checks (default all seven), in parallel; then the report
scanboard audit scout         # some checks; the others keep their last result in the report
scanboard --build             # rebuild the image first (scout or trivy, and the image secret scan read it)
scanboard --report-only       # no scan: rewrite the report (after editing the suppressions)
scanboard --open              # then open report.html in the browser (with a scan or --report-only)
scanboard --fail-on high      # exit 1 only for open findings of that severity or above
scanboard --save-baseline     # accept the current findings (at the end of a scan, or with --report-only)
scanboard --baseline          # exit 1 only for open findings not in the baseline
scanboard sonarqube           # SonarQube alone: code quality, and the security issues it finds
scanboard tool codeql …       # one scanner on its own, with its options (--help): gitleaks, semgrep, codeql, sonarqube
scanboard tool sonarqube --open   # SonarQube's own UI for this repository (the server left running; --stop stops it)
scanboard tool codeql --language python   # one CodeQL language: javascript, python, csharp
scanboard init [--plugin | --skill]
scanboard doctor
scanboard --version           # or -v
scanboard sbom [--out <folder>]   # a CycloneDX SBOM of each project's production dependencies (see SBOM)
scanboard assessment [--open]     # the assessment report for stakeholders, and its CycloneDX VDR (see Assessment)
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
check that was asked for failed or was already running, the build failed, or a usage error. Code quality findings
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
  `"A05:2025"`; every dependency, image and end-of-life finding is `A03:2025`, a leaked secret `A07:2025`).
- **`findings.sarif`**, SARIF 2.1.0 for GitHub code scanning or a SARIF viewer: open and suppressed findings (with
  the reason), the finding ID as the fingerprint. Findings with a file have a location; dependency and image findings
  don't, and GitHub shows only results with one. Code quality findings are a run of their own (tool SonarQube, rules
  tagged `quality`), so a viewer can leave them out. Rules are tagged with their weaknesses (`external/cwe/cwe-079`)
  and OWASP category (`owasp-top10-2025/a05`).

All three cover the checks in `checks`, plus any named on the command line or still running (a check taken out
of `checks` leaves the report; its last result is kept). They have:

- **Checks:** what each scanned, its result, when and on which commit it last ran, and how long it took. A ⚠️ marks a
  check that ran on another state of the code. While a check runs, its row shows "⏳ running since …" and the
  report is rewritten when each check ends.
- **Open findings,** most urgent first: by severity (critical, high, medium, low, note), then by area (what the
  running app exposes before dev tooling: `app`, `prod-dependency`, `image`, `git-history`, `config`, `scripts`,
  `dev-dependency`, `tests`), then by score. Each has its location (a link when it's in the working tree), details,
  and the fix.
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
Scout's CVE and package; gitleaks' fingerprint. They survive code moving around, so suppressions and commits can
refer to them.

**Secrets:** a finding never holds a secret value, only the rule, the place and gitleaks' fingerprint. An own secret
(a value from the project's `.env*` files) found in the history or the image is marked **rotate**: deleting the copy
doesn't undo the exposure, the key's owner must revoke and replace it. Such a finding can't be suppressed.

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

## Configuration

`scanboard.json` at the repository root: the settings, every one optional, and the [suppressions](#suppressions), one
file for all scanboard keeps in a repository (`scanboard.schema.json` gives your editor completion). The defaults
marked † follow the projects: below, those of a node project at the root.

| Setting                | Default                                                                    | Meaning                                                                                                                                                |
| ---------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `dataDir`              | `.scanboard`                                                               | git-ignored folder for all output (`security/`, `codeql/`, `gitleaks/`, `semgrep/`)                                                                    |
| `projects`             | detected                                                                   | the projects in the repository: `{ "type": "node" \| "python" \| "dotnet" \| "php", "path" }` (see Projects)                                           |
| `checks`               | all seven (not `trivy`)                                                    | what `scanboard` runs when no check is named; `trivy` in place of `scout` to scan the image with Trivy                                                 |
| `image.name`           | `<folder>:latest`                                                          | the image Scout (or Trivy) and the image secret scan read, and `--build` tags; without it, `<folder>:local` (the tag before 0.7) when only that exists |
| `image.context`        | `.`                                                                        | `docker build` context for `--build`                                                                                                                   |
| `image.dockerfile`     | —                                                                          | when it isn't `<context>/Dockerfile`                                                                                                                   |
| `image.buildArgs`      | `[]`                                                                       | extra `docker build` arguments (e.g. a `--secret`)                                                                                                     |
| `areas.app` †          | `src/`, `app/`, `pages/`, `components/`, `lib/`, `middleware.*`, `proxy.*` | path prefixes (or exact files) of the running app                                                                                                      |
| `areas.scripts` †      | `scripts/`                                                                 | developer scripts                                                                                                                                      |
| `areas.tests` †        | `test/`, `tests/`, `__tests__/`, `e2e/`                                    | tests (`*.test.*`, `*.spec.*`, `test_*.py`, `*_test.py` and `conftest.py` are tests wherever they are)                                                 |
| `envFiles`             | every `.env*` in the root but examples                                     | where own secrets are read from; gitleaks then finds their values anywhere else                                                                        |
| `gitleaks.allowlists`  | `[]`                                                                       | extra paths the working-tree and image secret scans skip: content that isn't yours, false positives in build output (see below)                        |
| `semgrep.configs` †    | `p/default`, `p/security-audit`, `p/owasp-top-ten`, `p/dockerfile`         | Semgrep registry rulesets                                                                                                                              |
| `codeql.pathsIgnore` † | `node_modules`, `.next`                                                    | folders CodeQL skips (the data folder always is)                                                                                                       |
| `codeql.packCheckDays` | `14`                                                                       | how often a scan downloads the latest query packs                                                                                                      |
| `codeql.quality`       | `true`                                                                     | also run each language's code-quality suite; its findings are quality findings, never counted for the exit code                                        |
| `sonarqube.exclusions` | `[]`                                                                       | globs of tracked files SonarQube doesn't judge (vendored or generated code); git-ignored files and `node_modules` always are                           |
| `sonarqube.keepServer` | `false`                                                                    | leave SonarQube's server running after a scan (faster next scans, about 2 GiB held)                                                                    |
| `sonarqube.coverage` † | `coverage/lcov.info`                                                       | Coverage reports the tests wrote (LCOV or Cobertura XML), imported as SonarQube's coverage of any language; `[]` imports none                          |

For other projects, under each project's folder: **node** the same lists; **python** the whole folder as `app`
(tests matched first), `tests/` and `test/`, `.venv`, `venv` and `__pycache__` skipped by CodeQL, `p/python` added;
**dotnet** the folder as `app`, test projects' folders as `tests`, `bin` and `obj` skipped, `p/csharp` added; **php**
the whole folder as `app` (Laravel's `app/`, `routes/`, `config/`, Symfony's `src/`…), `tests/` and `test/`, `vendor`
skipped, `p/php` added. A setting in the file replaces its default. `init` leaves `codeql` out of `checks` when no
project is in a language CodeQL analyzes (a PHP-only repository).

A typo is an error, not a silent default: an unknown setting stops every command with a message.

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
`<dataDir>/gitleaks/image.tar!<path>`. `rules` limits the entry to those gitleaks rules (`RuleID` in the raw
report); without it every rule is skipped there, own secrets included, so a real key copied into those files would go
unseen. The git history is never allowlisted: whatever was committed is a finding.

## Each check

- **audit**, once per project, merged into one check (the same advisory on the same package in two projects is one
  finding, a production dependency if either says so):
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
  - **python:** uv makes a fully pinned list, pip-audit audits it without resolving anything
    (`--no-deps --disable-pip`). From `uv.lock`: `uv export` with all groups, and without them for production;
    from `Pipfile.lock`: its `default` and `develop` sections, read directly; from requirements files and a plain
    `pyproject.toml`: `uv pip compile` (resolved now: the target says "no lockfile"), files named like
    `requirements-dev.txt` or `requirements/test.txt` as dev. Poetry < 2 projects (dependencies only in
    `[tool.poetry]`) aren't supported.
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
- **Flaws nobody has published yet,** in the dependencies or in the code; and each tool's own blind spots (CodeQL
  has no PHP and misses endpoints in `Program.cs`'s top-level statements; Scout and Trivy see the image as built,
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

`scanboard assessment` turns the last results (`findings.json`) into a vulnerability assessment report for the people
who don't read `report.html`: owners, clients, auditors. It runs no check: scan first. It writes
`<dataDir>/security/assessment.html`, one A4 page to read, print or save as PDF from the browser (`--open`), and
`assessment.md`, the same in Markdown (pandoc turns it into a Word document). Everything in it is generated.

It follows the structure the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
suggests for reports:

1. **Introduction:** document control, contents, scope (repository, commit, projects, image, each check with its
   tool and what it examined), limitations (checks that didn't complete, what automated checks don't find), timeline,
   disclaimer.
2. **Executive summary:** the overall risk (the highest open finding in what runs in production; development tooling
   alone makes it low at most), the counts by risk, what an update alone fixes, secrets to rotate, what changed since
   the previous scan, and the five most urgent recommendations.
3. **Findings:** a summary table, then each vulnerability in detail: risk (and CVSS score), OWASP Top 10:2025
   category, weakness (CWE), where, description, remediation, and each finding with its scanboard ID. A vulnerability
   is one component and its advisories, or one rule and the places it matched; its reference (`F-01`) is the
   document's. Then the accepted risks (the suppressions, with their reason and expiry) and what was resolved since the
   previous scan.
4. **Code quality,** when it was measured: SonarQube's measures and the count of quality findings.
5. **Appendices:** methodology (each check), the risk scale, OWASP Top 10:2025 coverage, the result files.

The risk is each tool's own rating (Critical to Informational, CVSS where the advisory has a score): scanboard doesn't
assess likelihood and impact separately, and the report says so. SonarQube's findings have no CWE yet, so they aren't
in an OWASP category. Suppressions edited after the last scan aren't in `findings.json`: `scanboard --report-only`
applies them, and `assessment` says when `scanboard.json` is newer than the results.

With the report, `assessment.cdx.json`: its vulnerable components (dependencies, image packages, end-of-life packages)
and their vulnerabilities as a [CycloneDX 1.6](https://cyclonedx.org/capabilities/vdr/) vulnerability disclosure
report (VDR), for Dependency-Track and other supply-chain tools. Each component once, by its package URL, at each
version installed; each finding a vulnerability with its advisory, the tool's rating and score, CWEs, the fix and the
component it affects (and scanboard's ID, check, area and OWASP category as properties). Its analysis says what was
done about it: an open finding is `in_triage` (response `update` when a fixed version exists), an accepted one
`will_not_fix` with the suppression's reason and expiry. Findings in the code aren't components: they're in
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

Each SBOM names the project as its subject (`metadata.component`: the name and version from `package.json`,
`composer.json` or `pyproject.toml`, else the folder's), lists the packages with their package URLs (and the licences
the lockfile records), and starts the dependency graph at the project's direct dependencies. For .NET the graph stops
there: the package list doesn't say which package pulls which. Exit code 0, or 2 when a project's SBOM couldn't be
written (the others still are).

## The skill: scanboard-fix

A Claude Code skill that works through the report: triage, then one verified commit per root cause (with a test),
suppressions with real reasons, escalations for what only a person can decide (rotating a key, accepting a risk). It
never pushes, never weakens a check, never reads a secret.

- **As a plugin** (updates with this repository): `scanboard init --plugin` declares it in the project's
  `.claude/settings.json`; then, once per machine, `claude plugin install scanboard@scanboard --scope project`. Or
  by hand: `/plugin marketplace add websolutespa/scanboard`, `/plugin install scanboard@scanboard`.
- **As a copy:** `scanboard init --skill` copies it to `.claude/skills/scanboard-fix/` (re-run after updating).

Then `/scanboard-fix`, optionally with finding IDs, a check name or a minimum severity, checks to leave out (`-secrets`,
or `skip secrets`) and instructions in words: `/scanboard-fix critical -secrets`, or `/scanboard-fix resolve only
critical, skip gitleaks`. They narrow the work, never relax the skill's rules; a secret to rotate that they leave out
is still listed in its summary.

## What leaves your machine

scanboard has no telemetry, and the source code never leaves the machine: the scans run locally. What the checks send
is package names and versions, advisory IDs, and Scout's package identifiers (Trivy's are none: it downloads its
database and matches locally).

| Check                        | Sends                                                                                                                                                                               | To                                                                                  |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `audit`, node                | each dependency's name and version (`pnpm audit`, `npm audit`, `yarn audit` or `yarn npm audit`, `bun audit`); yarn 2+'s telemetry off                                              | the npm registry the package manager uses                                           |
| `audit`, python              | package names and versions (uv resolving requirements files or `pyproject.toml`; pip-audit's vulnerability lookup)                                                                  | PyPI, or the index uv is configured with                                            |
| `audit`, dotnet              | package names and versions (`dotnet restore`, `dotnet list package --vulnerable`); .NET's telemetry off                                                                             | the NuGet feeds the projects use                                                    |
| `audit`, php                 | package names (`composer audit` asks for their advisories and matches the locked versions itself)                                                                                   | Packagist, or the Composer repositories configured                                  |
| `audit`, python, dotnet, php | advisory IDs only, never a package list, to fill in severities and fixed versions (cached 7 days)                                                                                   | [OSV](https://osv.dev)                                                              |
| `eol`                        | nothing about the project: the whole catalogue is downloaded                                                                                                                        | endoflife.date                                                                      |
| `scout`                      | the image's package identifiers (PURLs) and layer digests, not the image; Docker [doesn't keep them](https://docs.docker.com/scout/deep-dive/data-handling/) after a local analysis | Docker Scout                                                                        |
| `trivy`                      | nothing about the image: the vulnerability database is downloaded; telemetry and the version check off                                                                              | mirror.gcr.io or ghcr.io; Docker Hub for its image                                  |
| `secrets`                    | nothing: gitleaks reads the git history, the working tree and an export of the image locally                                                                                        |                                                                                     |
| `semgrep`                    | the rulesets' names, to download them (and the sign-in, with `SEMGREP_APP_TOKEN`); `semgrep scan` uploads no code and no results, and its metrics are off                           | semgrep.dev; Docker Hub for the `semgrep/semgrep` image                             |
| `codeql`                     | nothing about the code: the query packs are downloaded                                                                                                                              | GitHub's container registry (ghcr.io)                                               |
| `sonarqube`                  | nothing: the server and the scanner run locally, with telemetry and the update centre off; with dotnet projects, their build's restore (as for `audit`)                             | Docker Hub for the two images; nuget.org for SonarScanner for .NET; the NuGet feeds |
| `assessment`                 | nothing: it reads `findings.json`                                                                                                                                                   | nothing                                                                             |
| `sbom`                       | nothing: syft runs without network; for dotnet projects, the restore (as for `audit`)                                                                                               | Docker Hub for syft's image; the NuGet feeds                                        |

Also: npx downloads scanboard from npm; `--build` pulls the Dockerfile's base images (`docker build --pull`); without
the package in `node_modules`, `init` points the files' `$schema` to unpkg, which your editor fetches. The report is
written locally, and the HTML report loads nothing from the network.

## Requirements and licences

| Tool                              | Needed for                                                                                                                                     | Licence / cost                                                                                            |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Node ≥ 22, git                    | everything                                                                                                                                     | free                                                                                                      |
| pnpm, npm ≥ 7, yarn, bun ≥ 1.2.15 | audit of node projects (whichever the lockfile belongs to; yarn 2+ through corepack)                                                           | free                                                                                                      |
| uv, pip-audit                     | audit of python projects (uv also for the SBOM of one with `uv.lock`)                                                                          | free (MIT / Apache-2.0); e.g. `pipx install uv pip-audit`                                                 |
| syft                              | `sbom` of node, python and php projects (run from its image: nothing to install)                                                               | free (Apache-2.0)                                                                                         |
| .NET SDK ≥ 8                      | audit of dotnet projects; sonarqube's C# and VB.NET (it builds them)                                                                           | free (MIT)                                                                                                |
| Composer ≥ 2.6                    | audit of php projects (with PHP, which it runs on)                                                                                             | free (MIT)                                                                                                |
| Docker                            | scout or trivy, semgrep, sonarqube, image scans                                                                                                | Docker Desktop needs a paid subscription for commercial use in larger companies; check yours covers Scout |
| Trivy                             | trivy (run from its image: nothing to install)                                                                                                 | free (Apache-2.0)                                                                                         |
| gitleaks                          | secrets                                                                                                                                        | MIT                                                                                                       |
| Semgrep                           | semgrep                                                                                                                                        | CLI and community registry rules free; Pro rules and engine paid                                          |
| CodeQL CLI                        | codeql                                                                                                                                         | free only for open-source code; **anything else needs GitHub Code Security** (see below)                  |
| SonarQube Community Build         | sonarqube (run from its images, with the scanner: nothing to install; for C#, SonarScanner for .NET, installed by scanboard, and the .NET SDK) | free for any code (LGPL-3.0)                                                                              |

Without a tool, its check (or that project's audit) is skipped, and `doctor` says what's missing. To install or upgrade
the CodeQL CLI: [docs/install-codeql.md](docs/install-codeql.md); Docker Scout, without Docker Desktop or newer than
its: [docs/install-docker-scout.md](docs/install-docker-scout.md).

**CodeQL's terms** (`codeql --license`) are between you and GitHub; scanboard doesn't ship CodeQL. Without a GitHub
Code Security licence (formerly Advanced Security), CodeQL may only analyze code released under an OSI-approved licence
(a public repository with no licence isn't), and automated runs (CI, CD, schedules) only of such code hosted on
GitHub.com. It's licensed per user. For client, company or private code without that licence, leave it out:
`"checks": ["audit", "scout", "secrets", "semgrep"]`. `doctor` reminds you whenever `codeql` is in the checks.

## Developing scanboard

```bash
pnpm install
pnpm verify                        # typecheck, Prettier, tests
pnpm test:coverage                 # the tests with V8 coverage: summary here, coverage/index.html, coverage/lcov.info
pnpm dev doctor                    # the CLI from source, on this repository (pnpm dev <check> …)
pnpm scan                          # the same, then the report in the browser
pnpm build                         # dist/
pnpm fixtures python-uv            # a sample project, ready to scan: node-npm, python-uv, python-requirements, dotnet-sln, php-composer, mixed
pnpm e2e:audit                     # after pnpm build: the audit check on the node-npm, mixed and php-composer samples (needs npm, pnpm, .NET SDK, Composer)
```

The samples in `test/fixtures/` have deliberately old packages and vulnerable code. Their manifests, lockfiles and
Dockerfiles are stored as `*.fixture`, so that no tool counts them in this repository (Dependabot, scanboard's own
detection and `eol`), and the key the `mixed` sample leaks is generated when it's assembled: `pnpm fixtures <name>`
restores the real names, writes the key, and makes a git repository of its own in the OS temp folder
(`scanboard-fixtures/scanboard-fixture-<name>`), to scan with `node <here>/dist/cli.mjs`. Two have a Dockerfile, for
the image checks (`--build`, then `eol`, `scout` or `trivy`, `secrets`): `node-npm` on an end-of-life Node.js running
as root, with a right `.dockerignore`; `mixed` without one, so its `.env.local` and `.git` ship in the image with the
key. The image is named after the folder: `scanboard-fixture-node-npm:latest`. The outputs recorded from the real tools, which the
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

**CI** (`.github/workflows/verify.yml`): every push to `main` runs `pnpm verify` on Linux, Windows and macOS, on Node 22
and the current release, and `pnpm e2e:audit` on Linux and Windows. **Releases** are published by
`.github/workflows/publish.yml`, started by hand from `main` once the version is bumped: the same checks, then
`npm stage publish` through npm's trusted publishing, with provenance (no npm token stored in GitHub). The version
goes live when a maintainer approves it with 2FA (`npm stage list @websolutespa/scanboard`, then
`npm stage approve <id>`, or on npmjs.com).

## Licence

MIT
