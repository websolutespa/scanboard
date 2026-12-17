/**
 * The iac check's report (src/trivy.mts, fromIac in src/findings.mts): `trivy config --format json` turned into
 * findings, on a report recorded from Trivy 0.76.2 on a repository with a Dockerfile, a Kubernetes Deployment and a
 * Terraform module (test/samples/trivy-config.json: a few of their 31 failed checks, without the code excerpts).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromIac } from '../src/findings.mjs';
import { owaspOf } from '../src/owasp.mjs';
import { checkTrivyReport, iacKinds, trivyMisconfigurations, type TrivyReport } from '../src/trivy.mjs';

const report = JSON.parse(readFileSync(join(import.meta.dirname, 'samples', 'trivy-config.json'), 'utf8')) as TrivyReport;
/** what codeKeys(root) would give: the rule, the file and the lines, without reading a file */
const keyOf = (rule: string, path: string, start: number, end: number) => `${rule}|${path}|${start}-${end}`;
const findings = fromIac(report, keyOf);
const byRule = (rule: string) => findings.find((f) => f.rule === rule)!;

describe('trivy config report', () => {
  it('a schema 2 report, as the image check reads it; the kinds of configuration it read, in words', () => {
    expect(checkTrivyReport(report)).toBe(report);
    expect(iacKinds(report)).toEqual(['Dockerfile', 'Kubernetes', 'Terraform']);
    expect(iacKinds({ SchemaVersion: 2 })).toEqual([]);
    expect(
      iacKinds({
        SchemaVersion: 2,
        Results: [
          { Target: 'chart', Class: 'config', Type: 'helm' },
          { Target: 'plan.json', Class: 'config', Type: 'terraformplan-json' },
          { Target: 'x', Class: 'config', Type: 'something-new' },
          { Target: 'package-lock.json', Class: 'lang-pkgs', Type: 'npm' },
        ],
      }),
    ).toEqual(['Helm', 'Terraform plan', 'something-new']);
  });

  it('the failed checks only, each with its file; a Terraform module without failures has none', () => {
    const all = trivyMisconfigurations(report);
    expect(all.map((x) => `${x.result.Target} ${x.m.ID}`)).toEqual([
      'Dockerfile DS-0002',
      'Dockerfile DS-0026',
      'deploy/k8s/web.yaml KSV-0013',
      'deploy/k8s/web.yaml KSV-0017',
      'deploy/k8s/web.yaml KSV-0110',
      'infra/main.tf AWS-0090',
      'infra/main.tf AWS-0099',
      'infra/main.tf AWS-0107',
    ]);
    // a success, were it asked for (--include-non-failures), is not a finding
    const withPass: TrivyReport = {
      SchemaVersion: 2,
      Results: [{ Target: 'Dockerfile', Misconfigurations: [{ ID: 'DS-0001', Severity: 'MEDIUM', Status: 'PASS' }] }],
    };
    expect(trivyMisconfigurations(withPass)).toEqual([]);
  });
});

describe('fromIac', () => {
  it("each failed check a finding: Trivy's severity, the file and line, the resolution as the fix", () => {
    expect(findings).toHaveLength(8);
    expect(byRule('AWS-0107')).toMatchObject({
      check: 'iac',
      severity: 'high',
      area: 'config',
      title: 'Security groups should not allow unrestricted ingress to SSH or RDP from any IP address.',
      location: 'infra/main.tf:11',
      file: 'infra/main.tf',
      line: 11,
      url: 'https://avd.aquasec.com/misconfig/aws-0107',
    });
    expect(byRule('AWS-0107').fix).toMatch(
      /^Set a more restrictive CIDR range\. A setting that is right for this deployment is suppressed/,
    );
    expect(byRule('AWS-0107').details).toMatch(
      /^Security group rule allows unrestricted ingress from any IP address\. · resource aws_security_group\.web · /,
    );
    expect(byRule('KSV-0017')).toMatchObject({ severity: 'high', location: 'deploy/k8s/web.yaml:16', line: 16 });
    expect(byRule('DS-0026')).toMatchObject({ severity: 'low' });
    // a misconfiguration: OWASP's A02, though Trivy's checks name no CWE
    expect(byRule('AWS-0107').cwe).toBeUndefined();
    expect(owaspOf(byRule('AWS-0107'))).toBe('A02:2025');
  });

  it('a check that names no line: the file alone, its ID by the check, the file and the resource', () => {
    const f = byRule('DS-0002');
    expect(f).toMatchObject({ location: 'Dockerfile', file: 'Dockerfile', severity: 'high' });
    expect(f.line).toBeUndefined();
    expect(f.details).toBe(
      "Specify at least 1 USER command in Dockerfile with non-root user as argument · Running containers with 'root' user can lead to a container escape situation. It is a best practice to run containers as non-root users, which can be done by adding a 'USER' statement to the Dockerfile.",
    );
  });

  it('IDs: stable, a public API (suppressions refer to them); by the code at the lines, not the line number', () => {
    expect(findings.map((f) => f.id)).toEqual([
      'iac-1fe4bf92',
      'iac-0a7f00c8',
      'iac-c965114f',
      'iac-63f95702',
      'iac-8be7936b',
      'iac-41f764d9',
      'iac-91e488df',
      'iac-a5b16da2',
    ]);
    // the key codeKeys gives: the check (and the resource), the file, the lines
    const keys: string[] = [];
    fromIac(report, (rule, path, start, end) => (keys.push(`${rule.replace('\0', ' ')} ${path} ${start}-${end}`), 'k'));
    expect(keys).toContain('AWS-0107 aws_security_group.web infra/main.tf 11-11');
    expect(keys).toContain('KSV-0017  deploy/k8s/web.yaml 16-19');
    expect(keys).toHaveLength(6); // the two Dockerfile checks name no line
  });

  it('the same check twice at the same code: told apart by their order; one in a test folder is a test', () => {
    const twice: TrivyReport = {
      SchemaVersion: 2,
      Results: [
        {
          Target: 'k8s\\a.yaml',
          Class: 'config',
          Type: 'kubernetes',
          Misconfigurations: [
            { ID: 'KSV-0017', Severity: 'HIGH', CauseMetadata: { StartLine: 3, EndLine: 4 } },
            { ID: 'KSV-0017', Severity: 'HIGH', CauseMetadata: { StartLine: 3, EndLine: 4 } },
            { ID: 'KSV-0001', Severity: 'UNKNOWN', Resolution: 'Set it', CauseMetadata: { StartLine: 0 } },
          ],
        },
        { Target: 'test/fixtures/Dockerfile', Misconfigurations: [{ ID: 'DS-0002', Severity: 'HIGH' }] },
      ],
    };
    const [a, b, c, d] = fromIac(twice, keyOf);
    expect(a.id).not.toBe(b.id);
    expect(a.location).toBe('k8s/a.yaml:3');
    // a severity Trivy doesn't rate: medium; line 0: none
    expect(c).toMatchObject({ severity: 'medium', location: 'k8s/a.yaml' });
    expect(c.fix).toMatch(/^Set it\. /);
    expect(d.area).toBe('tests');
    // the python layout ('./' is the application): configuration all the same
    const python = { app: ['./'], scripts: [], tests: ['tests/'] };
    expect(fromIac(report, keyOf, python).every((f) => f.area === 'config')).toBe(true);
  });
});
