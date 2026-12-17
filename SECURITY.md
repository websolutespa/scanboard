# Security policy

## Reporting a vulnerability

Report it privately, through GitHub: [Report a vulnerability](https://github.com/websolutespa/scanboard/security/advisories/new)
(the repository's Security tab). Please don't open a public issue for it, and don't include a real secret or a
client's code in the report: a small example that shows the problem is enough.

Say what you ran (the command, scanboard's version, the operating system), what happened and what it lets someone do.
You'll get an answer within a week. A confirmed vulnerability is fixed in a new release and described in a GitHub
security advisory, with credit to you unless you'd rather not.

## Supported versions

The latest release on npm (`@websolutespa/scanboard`). Fixes aren't backported: upgrade to get them.

## What counts

scanboard runs on a developer's machine, on a repository that may not be trusted (a client's, a pull request's), and
writes reports people open in a browser. So these are vulnerabilities:

- A repository's content (a file name, a config, a lockfile, a scanner's output about it) that makes scanboard run a
  command, or write outside its data folder.
- Scanner output shown as anything but text in `report.html` or `assessment.html` (script or markup injection).
- A secret's value written to a report, a log or `findings.json`, or put on a command line.
- Source code, or anything the README's "What leaves your machine" table doesn't list, sent off the machine.
- A way to hide a finding without a suppression in `scanboard.json` (a `rotate` finding can't be suppressed at all).
- A problem in how scanboard is built and published (the workflows, the package's contents).

And these aren't:

- The sample projects in `test/fixtures/`: their old packages and vulnerable code are there on purpose.
- A vulnerability the scanners miss, or a false positive: that's a bug, for a public
  [issue](https://github.com/websolutespa/scanboard/issues).
- A vulnerability in a tool scanboard runs (gitleaks, Semgrep, CodeQL, Trivy, Docker Scout, SonarQube, syft, the
  package managers): report it to that project. If the way scanboard runs the tool makes it worse, that is ours.
- What a project's own build does when scanboard runs it on purpose (`dotnet restore` and SonarQube's C# build
  evaluate the repository's MSBuild files): the README says so, check by check.
