/**
 * The supply-chain part of `scanboard assessment` (assessment-write.mts writes it as assessment.cdx.json): a CycloneDX
 * 1.6 Vulnerability Disclosure Report (VDR, https://cyclonedx.org/capabilities/vdr/) of the vulnerable components the
 * last results name (dependencies, the image's packages, end-of-life packages), from findings.json.
 *
 * Each component once, by its package URL (the tool's, for an image's packages; built from the ecosystem otherwise),
 * each version it's installed at; each finding a vulnerability: its advisory as the ID, the tool's rating and score,
 * its CWEs, the fix as the recommendation, the component and version it affects; the CVEs it's also known by as its
 * references, and what is known of its exploitation (CISA's KEV, FIRST's EPSS) as properties. Its analysis says what the project
 * did about it, VEX-style: an open finding is in triage (with "update" as the response when a fixed version exists);
 * an accepted one (a suppression) is "will not fix", its reason as the detail. Findings in the code aren't
 * components: they're in findings.sarif. Pure: tested in test/vdr.test.ts.
 */
import type { CheckEntry, Entry, FindingsFile } from './assessment.mjs';
import { CHECK_NAMES, escalationText, isSecurity, type Severity, type Suppression } from './findings.mjs';
import { owaspOf } from './owasp.mjs';
import { purlOf, SPEC_VERSION } from './sbom.mjs';

export interface VdrComponent {
  type: 'library';
  'bom-ref': string;
  name: string;
  version: string;
  purl: string;
}

export interface VdrVulnerability {
  'bom-ref': string;
  id: string;
  source?: { name: string; url?: string };
  /** the same vulnerability under its other IDs: the CVEs of a GHSA */
  references?: { id: string; source: { name: string; url?: string } }[];
  ratings: { source?: { name: string }; score?: number; severity: 'critical' | 'high' | 'medium' | 'low' | 'info' }[];
  cwes?: number[];
  description: string;
  detail?: string;
  recommendation: string;
  advisories?: { url: string }[];
  analysis: { state?: 'in_triage'; response?: ('update' | 'will_not_fix')[]; detail?: string };
  affects: { ref: string; versions: { version: string; status: 'affected' }[] }[];
  properties: { name: string; value: string }[];
}

export interface Vdr {
  bomFormat: 'CycloneDX';
  specVersion: string;
  serialNumber: string;
  version: 1;
  metadata: {
    timestamp: string;
    tools: { components: { type: 'application'; name: string; version: string }[] };
    component: { type: 'application'; 'bom-ref': string; name: string; properties: { name: string; value: string }[] };
  };
  components: VdrComponent[];
  vulnerabilities: VdrVulnerability[];
}

export interface VdrContext {
  project: string;
  /** scanboard's version */
  version: string;
  generatedAt: number;
  /** urn:uuid:…, new for each document */
  serialNumber: string;
}

const SEVERITY: Record<Severity, VdrVulnerability['ratings'][number]['severity']> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  note: 'info',
};

/** The findings' ecosystems as scanboard's SBOM names them (purlOf); the others' URLs come from their tool. */
const SBOM_TYPE: Record<string, 'node' | 'python' | 'php' | 'dotnet'> = { npm: 'node', pypi: 'python', packagist: 'php', nuget: 'dotnet' };

const purl = (p: NonNullable<Entry['package']>, version: string) =>
  p.purl ||
  (SBOM_TYPE[p.ecosystem]
    ? purlOf(SBOM_TYPE[p.ecosystem], p.name, version)
    : `pkg:${p.ecosystem.toLowerCase()}/${p.name.split('/').map(encodeURIComponent).join('/')}${version ? `@${encodeURIComponent(version)}` : ''}`);

/** Where an advisory ID is published: its source in the VDR. */
function sourceOf(id: string): VdrVulnerability['source'] | undefined {
  if (/^GHSA-/i.test(id)) return { name: 'GitHub Advisory Database', url: `https://github.com/advisories/${id}` };
  if (/^CVE-/i.test(id)) return { name: 'NVD', url: `https://nvd.nist.gov/vuln/detail/${id}` };
  if (/^(PYSEC|OSV|RUSTSEC|GO)-/i.test(id)) return { name: 'OSV', url: `https://osv.dev/vulnerability/${id}` };
  return undefined;
}

const webUrl = (u: string | undefined) => (u && /^https?:\/\//i.test(u) ? u : undefined);

export function vdrOf(data: FindingsFile, ctx: VdrContext): Vdr {
  const tools = new Map<string, string | undefined>(data.checks.map((c: CheckEntry) => [c.check, c.tool]));
  const entries: { f: Entry; suppression?: Suppression }[] = [
    ...data.open.map((f) => ({ f })),
    ...(data.suppressed ?? []).map(({ suppression, ...f }) => ({ f, suppression })),
  ].filter(({ f }) => f.package && isSecurity(f));
  const components = new Map<string, VdrComponent>();
  const vulnerabilities = entries.map(({ f, suppression }): VdrVulnerability => {
    const p = f.package!;
    // an npm package installed at several versions: "1.2.3, 1.4.0"
    const versions = p.version.split(/,\s*/).filter(Boolean);
    const affects = (versions.length ? versions : ['']).map((version) => {
      const ref = purl(p, version);
      if (!components.has(ref)) components.set(ref, { type: 'library', 'bom-ref': ref, name: p.name, version, purl: ref });
      return { ref, versions: [{ version, status: 'affected' as const }] };
    });
    const owasp = owaspOf(f);
    const url = webUrl(f.url);
    const others = (f.cve ?? []).filter((c) => c.toUpperCase() !== f.rule.toUpperCase());
    return {
      'bom-ref': f.id,
      id: f.rule,
      source: sourceOf(f.rule) ?? (url ? { name: CHECK_NAMES[f.check].label, url } : undefined),
      ...(others.length ? { references: others.map((id) => ({ id, source: sourceOf(id)! })) } : {}),
      ratings: [{ source: { name: tools.get(f.check) ?? CHECK_NAMES[f.check].label }, score: f.score, severity: SEVERITY[f.severity] }],
      ...(f.cwe?.length ? { cwes: f.cwe.map((c) => Number(c.slice(4))) } : {}),
      description: f.title,
      ...(f.details ? { detail: f.details } : {}),
      recommendation: f.fix,
      ...(url ? { advisories: [{ url }] } : {}),
      analysis: suppression
        ? {
            response: ['will_not_fix'],
            detail: [
              `Accepted: ${suppression.reason}${suppression.expires ? ` (until ${suppression.expires})` : ''}`,
              f.escalation ? `Escalated: ${escalationText(f.escalation).replace(/^escalated /, '')}` : '',
            ]
              .filter(Boolean)
              .join('. '),
          }
        : {
            state: 'in_triage',
            ...(f.fixable ? { response: ['update'] } : {}),
            ...(f.escalation ? { detail: `Escalated: ${escalationText(f.escalation).replace(/^escalated /, '')}` } : {}),
          },
      affects,
      properties: [
        { name: 'scanboard:id', value: f.id },
        { name: 'scanboard:check', value: f.check },
        { name: 'scanboard:area', value: f.area },
        ...(p.fixedIn ? [{ name: 'scanboard:fixed-in', value: p.fixedIn }] : []),
        ...(owasp ? [{ name: 'scanboard:owasp', value: owasp }] : []),
        ...(f.kev
          ? [{ name: 'scanboard:kev', value: [f.kev.cve, f.kev.added, f.kev.ransomware ? 'ransomware' : ''].filter(Boolean).join(' ') }]
          : []),
        ...(f.epss
          ? [
              { name: 'scanboard:epss', value: String(f.epss.score) },
              { name: 'scanboard:epss-percentile', value: String(f.epss.percentile) },
            ]
          : []),
        ...(f.new ? [{ name: 'scanboard:new', value: 'true' }] : []),
      ],
    };
  });
  return {
    bomFormat: 'CycloneDX',
    specVersion: SPEC_VERSION,
    serialNumber: ctx.serialNumber,
    version: 1,
    metadata: {
      timestamp: new Date(ctx.generatedAt).toISOString(),
      tools: { components: [{ type: 'application', name: 'scanboard', version: ctx.version }] },
      component: {
        type: 'application',
        'bom-ref': ctx.project,
        name: ctx.project,
        properties: [
          ...(data.branch ? [{ name: 'scanboard:branch', value: data.branch }] : []),
          ...(data.commit ? [{ name: 'scanboard:commit', value: data.commit }] : []),
          ...(data.dirty ? [{ name: 'scanboard:uncommitted-changes', value: 'true' }] : []),
          { name: 'scanboard:results', value: data.generatedAt },
        ],
      },
    },
    components: [...components.values()].sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref'])),
    vulnerabilities,
  };
}
