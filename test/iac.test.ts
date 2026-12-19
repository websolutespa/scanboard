/**
 * The iac check's report (src/trivy.mts, fromIac in src/findings.mts): `trivy config --format json` turned into
 * findings, on a report recorded from Trivy 0.76.2 on a repository with a Dockerfile, a Kubernetes Deployment and a
 * Terraform module (test/samples/trivy-config.json: a few of their 31 failed checks, without the code excerpts).
 * scanboard's own Compose checks (rules/compose) on the iac sample's Compose file: test/samples/trivy-config-compose.json,
 * recorded from Trivy 0.77.0 on test/fixtures/iac/docker-compose.yml.fixture (`pnpm e2e:iac` runs them for real).
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromIac } from '../src/findings.mjs';
import { owaspOf } from '../src/owasp.mjs';
import { checkTrivyReport, composeLine, IAC_SCANNERS, iacKinds, trivyMisconfigurations, type TrivyReport } from '../src/trivy.mjs';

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

describe("Compose files: scanboard's own checks", () => {
  const sample = JSON.parse(readFileSync(join(import.meta.dirname, 'samples', 'trivy-config-compose.json'), 'utf8')) as TrivyReport;
  const text = readFileSync(join(import.meta.dirname, 'fixtures', 'iac', 'docker-compose.yml.fixture'), 'utf8');
  const compose = fromIac(sample, keyOf, undefined, (_file, resource) => composeLine(text, resource));
  const rules = join(import.meta.dirname, '..', 'rules');

  it('every rule fired on the sample, as Trivy read it: the kind is Compose', () => {
    expect(checkTrivyReport(sample)).toBe(sample);
    expect(iacKinds(sample)).toEqual(['Compose']);
    const ids = readdirSync(join(rules, 'compose'))
      .filter((f) => f !== 'lib.rego')
      .map((f) => /^#\s+id: (SB-COMPOSE-\d{4})$/m.exec(readFileSync(join(rules, 'compose', f), 'utf8'))![1])
      .sort();
    expect(ids).toEqual([
      'SB-COMPOSE-0001',
      'SB-COMPOSE-0002',
      'SB-COMPOSE-0003',
      'SB-COMPOSE-0004',
      'SB-COMPOSE-0005',
      'SB-COMPOSE-0006',
      'SB-COMPOSE-0007',
      'SB-COMPOSE-0008',
      'SB-COMPOSE-0009',
    ]);
    expect([...new Set(compose.map((f) => f.rule))].sort()).toEqual(ids);
  });

  it("each finding at its setting's line, the Docker page as its url, the recommended action as its fix", () => {
    expect(compose.map((f) => `${f.rule} ${f.severity} ${f.location}`)).toEqual([
      'SB-COMPOSE-0001 high docker-compose.yml:9',
      'SB-COMPOSE-0002 high docker-compose.yml:12',
      'SB-COMPOSE-0002 high docker-compose.yml:24', // the long syntax: the source's line
      'SB-COMPOSE-0003 high docker-compose.yml:29',
      'SB-COMPOSE-0003 high docker-compose.yml:10',
      'SB-COMPOSE-0003 high docker-compose.yml:18',
      'SB-COMPOSE-0004 medium docker-compose.yml:31',
      'SB-COMPOSE-0004 medium docker-compose.yml:32',
      'SB-COMPOSE-0004 medium docker-compose.yml:15', // from the x-defaults anchor: the service's line
      'SB-COMPOSE-0005 high docker-compose.yml:20',
      'SB-COMPOSE-0006 low docker-compose.yml:27',
      'SB-COMPOSE-0006 low docker-compose.yml:15',
      'SB-COMPOSE-0007 high docker-compose.yml:53', // /etc, not /etc/localtime nor a named volume
      'SB-COMPOSE-0007 high docker-compose.yml:71', // the long syntax: the source's line
      'SB-COMPOSE-0007 high docker-compose.yml:74',
      'SB-COMPOSE-0008 medium docker-compose.yml:50', // 5432 on every interface, not 6379 on the loopback
      'SB-COMPOSE-0008 medium docker-compose.yml:66', // [::] is every interface too
      'SB-COMPOSE-0009 low docker-compose.yml:68', // ${PORT:-8081} names no address
      'SB-COMPOSE-0009 low docker-compose.yml:62', // the long syntax without host_ip
      'SB-COMPOSE-0009 low docker-compose.yml:61', // a container port alone: a host port the engine picks
    ]);
    // read-only said; HTTPS (8443:443) meant for the network and the loopback's 6380 give nothing
    expect(compose.filter((f) => f.rule === 'SB-COMPOSE-0007').map((f) => f.details!.split(' · ')[0])).toEqual([
      'service "db" mounts the host\'s /etc read-only',
      'service "monitor" mounts the host\'s /proc read-only',
      'service "monitor" mounts the host\'s ~/.ssh',
    ]);
    // web runs privileged: that finding, not also one for no-new-privileges; api is hardened, cache empty
    expect(compose.filter((f) => f.rule === 'SB-COMPOSE-0006').map((f) => f.details)).toEqual([
      expect.stringMatching(/^service "admin" has no no-new-privileges · resource services\.admin · /),
      expect.stringMatching(/^service "worker" has no no-new-privileges · resource services\.worker · /),
    ]);
    expect(compose.find((f) => f.rule === 'SB-COMPOSE-0001')).toMatchObject({
      check: 'iac',
      area: 'config',
      title: 'A Compose service runs privileged',
      file: 'docker-compose.yml',
      line: 9,
      url: 'https://docs.docker.com/reference/compose-file/services/#privileged',
    });
    expect(compose[0].fix).toMatch(/^Remove privileged: true; add only the capabilities the service needs .*\. A setting that is right/);
    expect(owaspOf(compose[0])).toBe('A02:2025');
  });

  it("IDs by the rule, the file and the setting's path, never the line: a line moved keeps its ID", () => {
    expect(compose.map((f) => f.id)).toEqual([
      'iac-b607fa88',
      'iac-9a8d33a4',
      'iac-54a7de43',
      'iac-717ae15a',
      'iac-3ef5a846',
      'iac-2f550072',
      'iac-97f3eae9',
      'iac-533f205d',
      'iac-8411be07',
      'iac-a2c496b4',
      'iac-ba2af654',
      'iac-f0b5c277',
      'iac-d6ee8233',
      'iac-3a2fc931',
      'iac-6d54269f',
      'iac-94defb56',
      'iac-409b98f2',
      'iac-867c451d',
      'iac-f2fbdbc1',
      'iac-31a8460d',
    ]);
    const moved = fromIac(sample, keyOf, undefined, (_file, resource) => composeLine(`# a comment\n\n${text}`, resource));
    expect(moved.map((f) => f.id)).toEqual(compose.map((f) => f.id));
    expect(moved[0].line).toBe(11);
    // no text to read: the file alone, the same IDs
    const unread = fromIac(sample, keyOf);
    expect(unread.map((f) => f.id)).toEqual(compose.map((f) => f.id));
    expect(unread[0]).toMatchObject({ location: 'docker-compose.yml' });
    expect(unread[0].line).toBeUndefined();
  });

  it('Trivy runs its default scanners and the generic YAML one, which the schema keeps to Compose files', () => {
    expect(IAC_SCANNERS).toEqual([
      'azure-arm',
      'cloudformation',
      'dockerfile',
      'helm',
      'kubernetes',
      'terraform',
      'terraformplan-json',
      'terraformplan-snapshot',
      'ansible',
      'yaml',
    ]);
    const schema = JSON.parse(readFileSync(join(rules, 'schemas', 'compose.json'), 'utf8')) as { required: string[] };
    expect(schema.required).toEqual(['services']);
    const pkg = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')) as { files: string[] };
    expect(pkg.files).toContain('rules');
  });
});

describe('composeLine', () => {
  const file = [
    '# a stack',
    'name: shop',
    'services:',
    '  "web.front":',
    '    image: web',
    '    cap_add: [SYS_ADMIN, NET_ADMIN]',
    '    security_opt:',
    '',
    '      # turned off for the debugger',
    "      - 'seccomp:unconfined'",
    '  db:',
    '    image: postgres',
    '    volumes:',
    '      - db:/var/lib/postgresql/data',
    '    ports:',
    '      - "8080:8080"',
    '      - 80 # the engine picks the host port',
    '      - target: 9100',
    'volumes:',
    '  db:',
    '    privileged: true',
  ].join('\r\n');

  it('a service (a quoted name with a dot), a setting, an item in a block or a flow list', () => {
    expect(composeLine(file, 'services.web.front')).toBe(4);
    expect(composeLine(file, 'services.web.front.cap_add[NET_ADMIN]')).toBe(6);
    expect(composeLine(file, 'services.web.front.security_opt[seccomp:unconfined]')).toBe(10);
    expect(composeLine(file, 'services.db.volumes')).toBe(13);
    // the item itself before a line that has it: 80 isn't 8080:8080's
    expect(composeLine(file, 'services.db.ports[80]')).toBe(17);
    expect(composeLine(file, 'services.db.ports[8080:8080]')).toBe(16);
    expect(composeLine(file, 'services.db.ports[9100]')).toBe(18);
  });

  it("what isn't there falls back to the enclosing block, never to another one's", () => {
    // not in db's block: the volumes map below has a privileged key at the same depth, which isn't db's
    expect(composeLine(file, 'services.db.privileged')).toBe(11);
    expect(composeLine(file, 'services.db.volumes[/var/run/docker.sock]')).toBe(13);
    expect(composeLine(file, 'services.api')).toBeUndefined();
    expect(composeLine(file, 'deploy/k8s/web.yaml Deployment')).toBeUndefined();
    expect(composeLine('name: x\n', 'services.web')).toBeUndefined();
  });
});
