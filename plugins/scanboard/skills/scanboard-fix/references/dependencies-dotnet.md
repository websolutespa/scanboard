# Dependency fixes: NuGet packages (.NET)

For `audit` findings with `package.ecosystem` `nuget`, and the image's NuGet packages. The `details` say whether the
package is direct or transitive, and in which projects.

- **Direct:** raise the `PackageReference` version (or the `PackageVersion` in `Directory.Packages.props`, with
  Central Package Management).
- **Transitive:** upgrade the package that pulls it in if a release carries the fix; else add a direct
  `PackageReference` at the fixed version (with Central Package Management: `<CentralPackageTransitivePinningEnabled>`
  and a `PackageVersion`), with a comment naming the advisory.

Then `dotnet restore`. A package that only test projects use is still fixed, just ranked lower.

**Reachability** (triage evidence, SKILL.md step 2): the package's namespaces in `using` directives (and fully
qualified names) in the projects' own sources; for a transitive one, `dotnet nuget why <project> <pkg>` (SDK 8.0.4xx
and later) shows what pulls it in. The type or method the advisory names, when it names one.
