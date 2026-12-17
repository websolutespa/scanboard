/**
 * Trivy (https://trivy.dev), the image check for projects that choose it over Docker Scout: free (Apache-2.0), run
 * from its official image on any Docker engine, and nothing about the image leaves the machine (only the vulnerability
 * database is downloaded; telemetry off).
 *
 * The image is pinned by digest, never a tag: in March 2026 Trivy's release pipeline and its Docker Hub tags were
 * briefly compromised (GHSA-69fq-xp46-6x23); images referenced by digest weren't affected. To move to a newer release:
 * a version out for some weeks, the same digest on Docker Hub and ghcr.io/aquasecurity/trivy (docker buildx imagetools
 * inspect), then TRIVY_IMAGE here.
 *
 * Its JSON report (test/samples/trivy-image.json, from 0.76.2): Results per target, `os-pkgs` (the image's OS) and
 * `lang-pkgs` (node-pkg, python-pkg, jar…, each with the file it was found in). Pure, tested in test/trivy.test.ts.
 *
 * The same image runs the `iac` check: `trivy config` on the repository (test/samples/trivy-config.json, from 0.76.2),
 * misconfigurations in Dockerfiles, Kubernetes manifests, Helm charts, Terraform, CloudFormation, Azure ARM templates
 * and Ansible playbooks. Results per file (and per Terraform module), each with its `Misconfigurations`: the checks it
 * failed, by the checks built into the image (no download: tested in test/iac.test.ts).
 */

export const TRIVY_VERSION = '0.76.2';
export const TRIVY_IMAGE = `aquasec/trivy:${TRIVY_VERSION}@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb`;
/** a Docker volume shared by every repository: the database is about 150 MB to download, nearly 2 GB unpacked, refreshed when a day old */
export const TRIVY_CACHE_VOLUME = 'scanboard-trivy-cache';

export interface TrivyVulnerability {
  VulnerabilityID: string;
  PkgName: string;
  PkgPath?: string;
  PkgIdentifier?: { PURL?: string };
  InstalledVersion: string;
  FixedVersion?: string;
  /** fixed, affected, will_not_fix, fix_deferred, end_of_life… */
  Status?: string;
  SeveritySource?: string;
  PrimaryURL?: string;
  Title?: string;
  Severity: string;
  CweIDs?: string[];
  CVSS?: Record<string, { V3Score?: number; V3Vector?: string }>;
}
/** A check a configuration file failed (`trivy config`). */
export interface TrivyMisconfiguration {
  /** "Dockerfile Security Check" */
  Type?: string;
  /** DS-0002, KSV-0017, AWS-0107… */
  ID: string;
  Title?: string;
  Description?: string;
  /** what this file does wrong */
  Message?: string;
  /** builtin.dockerfile.DS002 */
  Namespace?: string;
  Resolution?: string;
  Severity: string;
  PrimaryURL?: string;
  References?: string[];
  /** FAIL; PASS only with --include-non-failures, which scanboard doesn't ask for */
  Status?: string;
  /** where: lines and resource when the check names them (a Dockerfile's missing USER names none) */
  CauseMetadata?: { Provider?: string; Service?: string; Resource?: string; StartLine?: number; EndLine?: number };
}
export interface TrivyResult {
  Target: string;
  /** os-pkgs, lang-pkgs; config */
  Class?: string;
  /** alpine, debian, ubuntu, node-pkg, python-pkg, jar, gobinary…; dockerfile, kubernetes, terraform, helm… */
  Type?: string;
  Vulnerabilities?: TrivyVulnerability[] | null;
  Misconfigurations?: TrivyMisconfiguration[] | null;
  MisconfSummary?: { Successes?: number; Failures?: number };
}
export interface TrivyReport {
  SchemaVersion: number;
  /** what Trivy read: the archive's path in its container; scanboard puts the image's name there */
  ArtifactName?: string;
  Trivy?: { Version?: string };
  Metadata?: { OS?: { Family?: string; Name?: string; EOSL?: boolean } };
  Results?: TrivyResult[] | null;
}

/** The report, or why it isn't one: an error or another shape must never read as "clean". */
export function checkTrivyReport(report: unknown): TrivyReport | string {
  if (typeof report !== 'object' || report === null || Array.isArray(report)) return 'not a JSON object';
  const r = report as Record<string, unknown>;
  if (r.SchemaVersion !== 2) return `report schema ${String(r.SchemaVersion)}, expected 2`;
  if (r.Results !== undefined && r.Results !== null && !Array.isArray(r.Results)) return '"Results" is not a list';
  return report as TrivyReport;
}

/** The OS Trivy found, in words: "alpine 3.16.3, past its end of life". */
export function trivyOs(report: TrivyReport): string | undefined {
  const os = report.Metadata?.OS;
  if (!os?.Family) return undefined;
  return `${os.Family}${os.Name ? ` ${os.Name}` : ''}${os.EOSL ? ', past its end of life' : ''}`;
}

/** The kinds of configuration `trivy config` reads, in words: its result types. */
export const IAC_KIND: Record<string, string> = {
  dockerfile: 'Dockerfile',
  kubernetes: 'Kubernetes',
  helm: 'Helm',
  terraform: 'Terraform',
  terraformplan: 'Terraform plan',
  cloudformation: 'CloudFormation',
  'azure-arm': 'Azure ARM',
  ansible: 'Ansible',
};

/** The kinds of configuration the report read, in words and in order: "Dockerfile, Kubernetes, Terraform". */
export function iacKinds(report: TrivyReport): string[] {
  const kinds = new Set((report.Results ?? []).filter((r) => r.Class === 'config' && r.Type).map((r) => r.Type!));
  const known = Object.keys(IAC_KIND).filter(
    (k) => kinds.has(k) || kinds.has(`${k}-json`) || [...kinds].some((x) => x.startsWith(`${k}-`)),
  );
  const other = [...kinds].filter((k) => !known.some((x) => k === x || k.startsWith(`${x}-`)));
  return [...known.map((k) => IAC_KIND[k]), ...other.sort()];
}

/** Every failed check with the file it was found in. */
export function trivyMisconfigurations(report: TrivyReport): { m: TrivyMisconfiguration; result: TrivyResult }[] {
  return (report.Results ?? []).flatMap((result) =>
    (result.Misconfigurations ?? []).filter((m) => !m.Status || m.Status === 'FAIL').map((m) => ({ m, result })),
  );
}

/** Every vulnerability with the result it was found in. */
export function trivyVulnerabilities(report: TrivyReport): { v: TrivyVulnerability; result: TrivyResult }[] {
  return (report.Results ?? []).flatMap((result) => (result.Vulnerabilities ?? []).map((v) => ({ v, result })));
}
