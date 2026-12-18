/**
 * `pnpm security`'s findings (src/findings.mts): each tool's output turned into one shape, IDs that stay
 * the same across runs, suppressions that need a reason, priority order, and a report that never holds a secret.
 * The inputs are trimmed copies of real tool output.
 */
import { describe, expect, it } from 'vitest';
import type { Finding as CodeqlFinding } from '../src/codeql-report.mjs';
import {
  applyEscalations,
  applySuppressions,
  areaOfFile,
  byPriority,
  CHECK_NAMES,
  codeqlHelp,
  mergeAudit,
  fromAudit,
  fromBulkAudit,
  fromCodeql,
  fromNpmAudit,
  fromGitleaks,
  fromScout,
  mergeImageFindings,
  fromSemgrep,
  fromSonarqube,
  fmtDebt,
  isQuality,
  measureRows,
  sides,
  sonarRuleUrl,
  parsePurl,
  renderReport,
  type AuditPart,
  type AuditReport,
  type CheckResult,
  type GitleaksResults,
  type ScoutSarif,
  type SecurityFinding,
  type SemgrepResults,
} from '../src/findings.mjs';
import type { SonarIssue, SonarqubeResults } from '../src/sonarqube-server.mjs';

const codeqlFinding = (o: Partial<CodeqlFinding> = {}): CodeqlFinding => ({
  ruleId: 'js/regex/missing-regexp-anchor',
  ruleName: 'Missing regular expression anchor',
  severity: 'medium',
  score: 7.8,
  cwes: ['CWE-20'],
  message: [{ text: 'This hostname pattern may match any domain.' }],
  loc: { file: 'src/lib/judges/index.ts', line: 42 },
  flow: [],
  pathCount: 0,
  fingerprint: '73daa2665177e17b:1',
  ...o,
});

const audit: AuditReport = {
  advisories: {
    '1101': {
      id: 1101,
      module_name: 'postcss',
      severity: 'moderate',
      title: 'PostCSS line return parsing error',
      url: 'https://github.com/advisories/GHSA-7fh5-64p2-3v2j',
      github_advisory_id: 'GHSA-7fh5-64p2-3v2j',
      cves: ['CVE-2023-44270'],
      vulnerable_versions: '<8.4.31',
      patched_versions: '>=8.4.31',
      findings: [{ version: '8.4.14', paths: ['. > next > postcss'] }],
    },
    '1102': {
      id: 1102,
      module_name: 'esbuild',
      severity: 'high',
      title: 'esbuild dev server CORS',
      github_advisory_id: 'GHSA-67mh-4wv8-2f99',
      patched_versions: '>=0.25.0',
      findings: [{ version: '0.24.2', paths: ['. > esbuild'] }],
    },
    '1103': {
      id: 1103,
      module_name: 'abandoned',
      severity: 'low',
      title: 'No fix',
      patched_versions: '<0.0.0',
      findings: [{ version: '1.0.0', paths: ['. > vitest > abandoned'] }],
    },
  },
};

const scout: ScoutSarif = {
  runs: [
    {
      tool: {
        driver: {
          name: 'docker scout',
          version: '1.28.0',
          rules: [
            {
              id: 'CVE-2026-107891',
              helpUri: 'https://scout.docker.com/v/CVE-2026-107891',
              properties: {
                'security-severity': '8.1',
                cvssV3_severity: 'HIGH',
                affected_version: '<1.2.6-r6',
                fixed_version: '1.2.6-r6',
                purls: ['pkg:apk/alpine/musl@1.2.6-r3?os_name=alpine&os_version=3.24'],
              },
            },
            {
              id: 'CVE-2026-2',
              properties: { cvssV3_severity: 'LOW', fixed_version: 'not fixed', purls: ['pkg:npm/%40scope/pkg@2.0.0'] },
            },
          ],
        },
      },
      results: [
        {
          ruleId: 'CVE-2026-107891',
          locations: [{ physicalLocation: { artifactLocation: { uri: '/lib/ld-musl-x86_64.so.1' } } }],
        },
        { ruleId: 'CVE-2026-2', locations: [] },
      ],
    },
  ],
};

const gitleaks: GitleaksResults = {
  gitleaks: '8.30.1',
  scans: [
    {
      scan: 'history',
      target: '40 commits',
      ms: 900,
      leaks: [
        {
          rule: 'own-secret-openai-api-key',
          description: 'OPENAI_API_KEY from .env',
          own: true,
          file: 'notes.txt',
          line: 3,
          commit: 'abcdef1234567890',
          fingerprint: 'abcdef12:notes.txt:own-secret-openai-api-key:3',
        },
      ],
    },
    {
      scan: 'tree',
      target: 'working tree',
      ms: 500,
      leaks: [
        {
          rule: 'generic-api-key',
          description: 'Generic API Key',
          own: false,
          file: 'scripts/x.mts',
          line: 7,
          fingerprint: 'scripts/x.mts:generic-api-key:7',
        },
        {
          rule: 'own-secret-openai-api-key',
          description: 'OPENAI_API_KEY from .env',
          own: true,
          file: '.data/scratch.txt',
          line: 1,
          fingerprint: '.data/scratch.txt:own-secret-openai-api-key:1',
        },
      ],
    },
    { scan: 'image', image: 'ollama-bench:local', target: 'image', ms: 0, skipped: 'no local image' },
  ],
};

const semgrepResult = (o: Partial<SemgrepResults['results'][number]> = {}): SemgrepResults['results'][number] => ({
  rule: 'javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring',
  severity: 'INFO',
  message:
    'Detected string concatenation with a non-literal variable in a util.format / console.log function. If an attacker injects a format specifier in the string, it will forge the log message. Try to use constant values for the format string.',
  file: 'scripts/smoke.ts',
  line: 30,
  key: '4444eeee5555ffff',
  cwe: ['CWE-134: Use of Externally-Controlled Format String'],
  owasp: ['A01:2025 - Broken Access Control'],
  confidence: 'LOW',
  likelihood: 'MEDIUM',
  impact: 'LOW',
  url: 'https://semgrep.dev/r/javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring',
  autofix: false,
  ...o,
});

const semgrep: SemgrepResults = {
  semgrep: '1.186.0',
  configs: ['p/default', 'p/dockerfile'],
  signedIn: true,
  scanned: 177,
  proOnlyRules: ['javascript.express.web.cors-default-config-express.cors-default-config-express'],
  errorFiles: 0,
  results: [
    semgrepResult({
      rule: 'javascript.vulnerable-components.node-version-brotli.node-version-brotli',
      severity: 'ERROR',
      title: 'Vulnerable Node.js Version in Version File',
      message: 'This Node.js version file pins a runtime that is affected by CVE-2026-111497.',
      file: '.nvmrc',
      line: 1,
      key: '0000aaaa1111bbbb',
      cwe: ['CWE-1104: Use of Unmaintained Third Party Components'],
      confidence: 'HIGH',
      likelihood: 'HIGH',
      impact: 'HIGH',
    }),
    semgrepResult(),
    // the same line twice (e.g. a copy further down): same key
    semgrepResult({ line: 32 }),
    semgrepResult({
      rule: 'dockerfile.lang.config.missing-healthcheck.missing-healthcheck',
      severity: 'WARNING',
      message: 'This Dockerfile has no HEALTHCHECK.',
      file: 'Dockerfile',
      line: 57,
      key: '2222cccc3333dddd',
      autofix: true,
    }),
  ],
};

const sonarIssue = (o: Partial<SonarIssue> = {}): SonarIssue => ({
  rule: 'typescript:S2871',
  ruleName: '"Array.prototype.sort()" and "Array.prototype.toSorted()" should use a compare function',
  language: 'ts',
  file: 'src/config.mts',
  line: 401,
  endLine: 401,
  message: 'Provide a compare function that depends on "String.localeCompare", to reliably sort elements alphabetically.',
  effort: '10min',
  impacts: [{ quality: 'RELIABILITY', severity: 'HIGH' }],
  key: '6666aaaa7777bbbb',
  ...o,
});

const sonarqube: SonarqubeResults = {
  sonarqube: '26.12.0.136340',
  scanner: '8.5.0.16571',
  projectKey: 'web-abc123',
  measures: { ncloc: 8201, ratings: { maintainability: 'A', reliability: 'D' }, languages: { ts: 8116 } },
  mostComplex: [],
  mostDuplicated: [],
  notRead: 0,
  notAnalyzed: [],
  issues: [
    sonarIssue(),
    // the same code twice in one file (a copy further down): same key
    sonarIssue({ line: 420, endLine: 420 }),
    sonarIssue({
      rule: 'Web:S5254',
      ruleName: undefined,
      language: 'web',
      file: 'docs/index.html',
      line: 1,
      message: 'Add "lang" and/or "xml:lang" attributes to this "<html>" element. Screen readers need it.',
      effort: undefined,
      impacts: [
        { quality: 'MAINTAINABILITY', severity: 'LOW' },
        { quality: 'RELIABILITY', severity: 'BLOCKER' },
      ],
      key: '8888cccc9999dddd',
    }),
    // a file-level issue on a test file; and one on the project as a whole, of a rule repository with no page
    sonarIssue({
      rule: 'typescript:S104',
      file: 'test/run.test.ts',
      line: undefined,
      endLine: undefined,
      impacts: [],
      key: 'aaaa0000bbbb1111',
    }),
    sonarIssue({
      rule: 'external_x:Y',
      file: undefined,
      line: undefined,
      impacts: [{ quality: 'MAINTAINABILITY', severity: 'NEW-ONE' }],
      key: 'cccc2222dddd3333',
    }),
  ],
};

describe('converting each tool', () => {
  it('CodeQL: rule, place, severity and score, help link, area from the path', () => {
    const [f] = fromCodeql([codeqlFinding()]);
    expect(f).toMatchObject({
      check: 'codeql',
      severity: 'medium',
      score: 7.8,
      area: 'app',
      rule: 'js/regex/missing-regexp-anchor',
      location: 'src/lib/judges/index.ts:42',
      file: 'src/lib/judges/index.ts',
      line: 42,
      url: 'https://codeql.github.com/codeql-query-help/javascript/js-regex-missing-regexp-anchor/',
    });
    expect(f.id).toMatch(/^codeql-[0-9a-f]{8}$/);
    expect(f.details).toContain('CWE-20');
    expect(f.cwe).toEqual(['CWE-20']);
    // none named: no empty list
    expect(fromCodeql([codeqlFinding({ cwes: [] })])[0]).not.toHaveProperty('cwe');
  });

  it("CodeQL: a code-quality rule's finding is a quality finding, with a refactor's advice; a security one isn't", () => {
    const [unused] = fromCodeql([codeqlFinding({ ruleId: 'js/unused-local-variable', quality: true, score: undefined })]);
    expect(unused.quality).toBe(true);
    expect(isQuality(unused)).toBe(true);
    expect(unused.fix).toMatch(/^Change the code as the rule's help explains\. /);
    const [anchor] = fromCodeql([codeqlFinding()]);
    expect(anchor).not.toHaveProperty('quality');
    expect(isQuality(anchor)).toBe(false);
  });

  it('CodeQL IDs survive the code moving (same line content), and change for another rule or file', () => {
    const id = (o: Partial<CodeqlFinding>) => fromCodeql([codeqlFinding(o)])[0].id;
    const base = id({});
    expect(id({ loc: { file: 'src/lib/judges/index.ts', line: 90 } })).toBe(base); // moved down, same fingerprint
    expect(id({ ruleId: 'js/xss' })).not.toBe(base);
    expect(id({ loc: { file: 'src/other.ts', line: 42 } })).not.toBe(base);
  });

  it('areas from paths', () => {
    expect(['src/a.ts', 'scripts/b.mts', 'test/c.ts', 'next.config.ts', 'scripts\\win.mts'].map((f) => areaOfFile(f))).toEqual([
      'app',
      'scripts',
      'tests',
      'config',
      'scripts',
    ]);
  });

  it('areas from the project config: its prefixes, an exact file name, and test files anywhere by name', () => {
    const areas = { app: ['app/', 'middleware.ts'], scripts: ['tools/'], tests: ['e2e/'] };
    const of = (f: string) => areaOfFile(f, areas);
    expect(of('app/page.tsx')).toBe('app');
    expect(of('middleware.ts')).toBe('app');
    expect(of('middleware.ts.bak')).toBe('config'); // an exact name, not a prefix
    expect(of('tools/seed.mts')).toBe('scripts');
    expect(of('src/a.ts')).toBe('config'); // not configured here
    expect(of('e2e/login.ts')).toBe('tests');
    expect(of('app/page.test.tsx')).toBe('tests');
    expect(of('lib/util.spec.mjs')).toBe('tests');
  });

  it(".github/ is configuration, also where the whole repository is the application ('./'); unless a prefix names it", () => {
    const python = { app: ['./'], scripts: ['scripts/'], tests: ['tests/'] };
    expect(areaOfFile('.github/workflows/ci.yml', python)).toBe('config');
    expect(areaOfFile('.github\\workflows\\ci.yml', python)).toBe('config');
    expect(areaOfFile('Dockerfile', python)).toBe('app');
    expect(areaOfFile('.githubx/a.py', python)).toBe('app');
    expect(areaOfFile('.github/workflows/ci.yml')).toBe('config');
    expect(areaOfFile('.github/scripts/release.py', { ...python, scripts: ['.github/scripts/'] })).toBe('scripts');
  });

  it('pnpm audit: production vs dev, direct vs transitive fix, no fix', () => {
    const fs = fromAudit(audit, new Set(['1101']));
    const by = (name: string) => fs.find((f) => f.package?.name === name)!;
    expect(by('postcss')).toMatchObject({
      severity: 'medium',
      area: 'prod-dependency',
      rule: 'GHSA-7fh5-64p2-3v2j',
      location: 'postcss@8.4.14',
      fixable: true,
      package: { fixedIn: '>=8.4.31', via: ['next'] },
    });
    expect(by('postcss').fix).toMatch(/Upgrade the dependency that pulls it in \(next\).*override .* in pnpm-workspace\.yaml/);
    expect(by('esbuild')).toMatchObject({ area: 'dev-dependency', severity: 'high' });
    expect(by('esbuild').fix).toBe('Upgrade esbuild to >=0.25.0.');
    expect(by('abandoned')).toMatchObject({ fixable: false, severity: 'low' });
    expect(by('abandoned').fix).toMatch(/No patched version/);
  });

  // issue #1: pnpm 10's paths have no spaces; a GHSA with two ranges of a package is two entries of the report
  const crossSpawn = (id: number, vulnerable: string, patched: string, version: string, path: string, severity: 'high' | 'moderate') => ({
    id,
    module_name: 'cross-spawn',
    severity,
    title: 'Regular Expression Denial of Service (ReDoS) in cross-spawn',
    url: 'https://github.com/advisories/GHSA-3xgq-45jj-v275',
    github_advisory_id: 'GHSA-3xgq-45jj-v275',
    cves: ['CVE-2024-21538'],
    vulnerable_versions: vulnerable,
    patched_versions: patched,
    cvss: { score: severity === 'high' ? 7.5 : 5.3 },
    cwe: ['CWE-1333'],
    findings: [{ version, paths: [path] }],
  });
  const twoRanges: AuditReport = {
    advisories: {
      '1100563': crossSpawn(1100563, '<6.0.6', '>=6.0.6', '6.0.5', '.>npm-run-all>cross-spawn', 'moderate'),
      '1100564': crossSpawn(1100564, '>=7.0.0 <7.0.5', '>=7.0.5', '7.0.3', '.>cross-env>cross-spawn', 'high'),
      '1100565': {
        id: 1100565,
        module_name: 'mongodb',
        severity: 'high',
        title: 'mongodb advisory',
        github_advisory_id: 'GHSA-xxxx-yyyy-zzzz',
        vulnerable_versions: '<7.8.0',
        patched_versions: '>=7.8.0',
        findings: [{ version: '7.6.0', paths: ['.>mongodb', '.>@payloadcms/db-mongodb>mongoose>mongodb'] }],
      },
      '1100566': { ...crossSpawn(1100566, '<1.0.0', '>=1.0.0', '0.9.0', '.>left-pad', 'moderate'), module_name: 'left-pad' },
    },
  };

  it('pnpm audit: one finding per GHSA and package, whatever its ranges, with every version, path and range', () => {
    const fs = fromAudit(twoRanges, new Set(['1100564']));
    const cs = fs.filter((f) => f.package?.name === 'cross-spawn');
    expect(cs).toHaveLength(1);
    expect(cs[0]).toMatchObject({
      id: fromAudit({ advisories: { x: twoRanges.advisories!['1100563'] } }, new Set())[0].id, // the ID it always had
      severity: 'high', // the most severe range
      score: 7.5,
      area: 'prod-dependency', // one range reaches production
      location: 'cross-spawn@6.0.5, 7.0.3',
      package: { version: '6.0.5, 7.0.3', fixedIn: '6.0.6, 7.0.5', via: ['npm-run-all', 'cross-env'] }, // a fix per range
      cwe: ['CWE-1333'],
    });
    expect(cs[0].details).toBe(
      'CVE-2024-21538 · vulnerable: <6.0.6 || >=7.0.0 <7.0.5 · .>npm-run-all>cross-spawn · .>cross-env>cross-spawn',
    );
    // each copy to its own range's fix, by what pulls it in; an override per range, as pnpm audit --fix writes them
    expect(cs[0].fix).toBe(
      'Upgrade the dependencies that pull it in to releases with a fixed cross-spawn: 6.0.6 or later for 6.0.5 (via npm-run-all), ' +
        '7.0.5 or later for 7.0.3 (via cross-env). If there are none yet, add an override per range in pnpm-workspace.yaml, each keeping ' +
        'its major version: "cross-spawn@<6.0.6": "^6.0.6", "cross-spawn@>=7.0.0 <7.0.5": "^7.0.5". Then run the tests.',
    );
    const yarn = fromAudit(twoRanges, new Set(), 'yarn').find((f) => f.package?.name === 'cross-spawn')!;
    expect(yarn.fix).toMatch(/add a resolution per range a dependent asks for, .*yarn why cross-spawn shows the ranges/);
    // one range left (6.x fixed by an override): that range's own advice, under the same ID
    const one = fromAudit({ advisories: { b: twoRanges.advisories!['1100564'] } }, new Set());
    expect(one[0]).toMatchObject({ id: cs[0].id, package: { version: '7.0.3', fixedIn: '>=7.0.5', via: ['cross-env'] } });
  });

  it("pnpm 10's paths (.>a>b): the direct dependencies, and a direct one upgraded itself", () => {
    const fs = fromAudit(twoRanges, new Set());
    expect(fs.find((f) => f.package?.name === 'left-pad')).toMatchObject({ package: { via: [] }, fix: 'Upgrade left-pad to >=1.0.0.' });
    const mongodb = fs.find((f) => f.package?.name === 'mongodb')!;
    expect(mongodb.package?.via).toEqual(['@payloadcms/db-mongodb']); // not itself
    expect(mongodb.fix).toMatch(
      /^Upgrade mongodb to >=7\.8\.0, and the dependency that pulls it in \(@payloadcms\/db-mongodb\) to a release/,
    );
  });

  it('yarn 4 and bun: a GHSA with two ranges of a package, one finding with both', () => {
    const line = (id: number, range: string, versions: string[], dependents: string[], severity: string) => ({
      name: 'cross-spawn',
      id,
      url: 'https://github.com/advisories/GHSA-3xgq-45jj-v275',
      title: 'ReDoS in cross-spawn',
      severity,
      range,
      cvss: severity === 'high' ? 7.5 : 5.3,
      cwe: ['CWE-1333'],
      versions,
      dependents,
    });
    const fs = fromBulkAudit(
      [line(1, '<6.0.6', ['6.0.5'], ['npm-run-all'], 'moderate'), line(2, '>=7.0.0 <7.0.5', ['7.0.3'], ['cross-env'], 'high')],
      new Set(),
      { direct: new Set(['npm-run-all', 'cross-env']), parents: new Map() },
      'bun',
    );
    expect(fs).toHaveLength(1);
    expect(fs[0]).toMatchObject({
      id: fromAudit({ advisories: { x: twoRanges.advisories!['1100563'] } }, new Set())[0].id, // as pnpm's
      severity: 'high',
      location: 'cross-spawn@6.0.5, 7.0.3',
      package: { fixedIn: '6.0.6, 7.0.5', via: ['cross-env', 'npm-run-all'] },
      details: 'vulnerable: <6.0.6 || >=7.0.0 <7.0.5 · CWE-1333',
    });
    expect(fs[0].fix).toMatch(
      /fixed cross-spawn: 6\.0\.6 or later for 6\.0\.5 \(via npm-run-all\), 7\.0\.5 or later for 7\.0\.3 \(via cross-env\)\./,
    );
    expect(fs[0].fix).toMatch(
      /bun's overrides set one version for every copy, so override "cross-spawn": "\^7\.0\.5" only if every dependent/,
    );
  });

  it('npm: a GHSA with two ranges of a package (two sources), one finding with both ranges', () => {
    const advisory = (source: number, range: string, severity: 'high' | 'moderate') => ({
      source,
      name: 'cross-spawn',
      dependency: 'cross-spawn',
      title: 'ReDoS in cross-spawn',
      url: 'https://github.com/advisories/GHSA-3xgq-45jj-v275',
      severity,
      cwe: ['CWE-1333'],
      cvss: { score: severity === 'high' ? 7.5 : 5.3 },
      range,
    });
    const fs = fromNpmAudit(
      {
        auditReportVersion: 2,
        vulnerabilities: {
          'cross-spawn': {
            name: 'cross-spawn',
            severity: 'high',
            isDirect: false,
            via: [advisory(1, '<6.0.6', 'moderate'), advisory(2, '>=7.0.0 <7.0.5', 'high')],
            effects: ['npm-run-all', 'cross-env'],
            nodes: ['node_modules/npm-run-all/node_modules/cross-spawn', 'node_modules/cross-spawn'],
            fixAvailable: false,
          },
          ...Object.fromEntries(
            ['npm-run-all', 'cross-env'].map((name) => [
              name,
              { name, severity: 'high' as const, isDirect: true, via: ['cross-spawn'], effects: [], nodes: [], fixAvailable: false },
            ]),
          ),
        },
      },
      new Set([1]),
      {
        packages: {
          'node_modules/npm-run-all/node_modules/cross-spawn': { version: '6.0.5' },
          'node_modules/cross-spawn': { version: '7.0.3' },
        },
      },
    );
    expect(fs).toHaveLength(1);
    expect(fs[0]).toMatchObject({
      severity: 'high',
      score: 7.5,
      area: 'prod-dependency',
      location: 'cross-spawn@6.0.5, 7.0.3',
      package: { fixedIn: '6.0.6, 7.0.5', via: ['cross-env', 'npm-run-all'] }, // each copy's range from its version
    });
    expect(fs[0].details).toMatch(/^vulnerable: <6\.0\.6 \|\| >=7\.0\.0 <7\.0\.5 · CWE-1333/);
    expect(fs[0].fix).toMatch(
      /fixed cross-spawn: 6\.0\.6 or later for 6\.0\.5, 7\.0\.5 or later for 7\.0\.3\. If there are none yet, add an override under each dependent/,
    );
  });

  it('Docker Scout: severity from the score, package from the purl, fixed or not', () => {
    const [musl, npm] = fromScout(scout, 'ollama-bench:local');
    expect(musl).toMatchObject({
      check: 'image',
      severity: 'high',
      score: 8.1,
      area: 'image',
      rule: 'CVE-2026-107891',
      location: 'ollama-bench:local: apk/musl@1.2.6-r3',
      package: {
        ecosystem: 'apk',
        name: 'musl',
        version: '1.2.6-r3',
        fixedIn: '1.2.6-r6',
        purl: 'pkg:apk/alpine/musl@1.2.6-r3?os_name=alpine&os_version=3.24',
      },
      fixable: true,
    });
    expect(musl.fix).toMatch(/--pull|apk upgrade/);
    expect(npm).toMatchObject({ severity: 'low', fixable: false, package: { ecosystem: 'npm', name: '@scope/pkg' } });
  });

  it("Docker Scout: each result's own package from its message; one finding per CVE and package, its copies merged", () => {
    // as Scout writes them (a pnpm app on a node image): the rule merges every package the CVE was found in
    const message = (pkg: string, range: string, fixed: string, score: string) => ({
      text: `Vulnerability    :X\nSeverity         :HIGH\nPackage          :${pkg}  \nAffected range   :${range}  \nFixed version    :${fixed}  \nCVSS Score       :${score}\n`,
    });
    const at = (uri: string) => [{ physicalLocation: { artifactLocation: { uri } } }];
    const sarif: ScoutSarif = {
      runs: [
        {
          tool: {
            driver: {
              rules: [
                {
                  id: 'CVE-2022-24999',
                  properties: {
                    'security-severity': '7.5',
                    affected_version: '>=6.7.0,<6.7.3',
                    fixed_version: '6.7.3',
                    purls: ['pkg:npm/express@4.17.1', 'pkg:npm/qs@6.7.0'],
                  },
                },
                {
                  id: 'CVE-2025-64756',
                  properties: {
                    'security-severity': '7.5',
                    fixed_version: '11.1.0',
                    purls: ['pkg:npm/glob@10.4.2', 'pkg:npm/glob@10.4.5'],
                  },
                },
                {
                  id: 'CVE-2026-7',
                  properties: { 'security-severity': '9.1', fixed_version: '7.1.0', purls: ['pkg:npm/cross-spawn@7.0.3'] },
                },
              ],
            },
          },
          results: [
            {
              ruleId: 'CVE-2022-24999',
              message: message('pkg:npm/qs@6.7.0', '>=6.7.0,<6.7.3', '6.7.3', '7.5'),
              locations: at('/app/node_modules/.pnpm/qs@6.7.0/node_modules/qs/package.json'),
            },
            {
              ruleId: 'CVE-2022-24999',
              message: message('pkg:npm/express@4.17.1', '<4.17.3', '4.17.3', '7.5'),
              locations: at('/app/node_modules/.pnpm/express@4.17.1/node_modules/express/package.json'),
            },
            {
              ruleId: 'CVE-2025-64756',
              message: message('pkg:npm/glob@10.4.5', '>=10.2.0,<10.5.0', '11.1.0', '7.5'),
              locations: at('/usr/local/lib/node_modules/pnpm/dist/node_modules/glob/package.json'),
            },
            {
              ruleId: 'CVE-2025-64756',
              message: message('pkg:npm/glob@10.4.2', '>=10.2.0,<10.5.0', '11.1.0', '7.5'),
              locations: at('/usr/local/lib/node_modules/npm/node_modules/glob/package.json'),
            },
            // the same package in two places: one finding
            {
              ruleId: 'CVE-2026-7',
              message: message('pkg:npm/cross-spawn@7.0.3', '>=7.0.0,<7.1.0', '7.1.0', '9.1'),
              locations: at('/usr/local/lib/node_modules/pnpm/dist/node_modules/cross-spawn/package.json'),
            },
            {
              ruleId: 'CVE-2026-7',
              message: message('pkg:npm/cross-spawn@7.0.3', '>=7.0.0,<7.1.0', '7.1.0', '9.1'),
              locations: at('/usr/local/lib/node_modules/npm/node_modules/cross-spawn/package.json'),
            },
          ],
        },
      ],
    };
    const fs = fromScout(sarif, 'shop:latest');
    expect(new Set(fs.map((f) => f.id)).size).toBe(fs.length); // no ID twice
    expect(fs.map((f) => `${f.rule} ${f.package?.name}@${f.package?.version} → ${f.package?.fixedIn}`)).toEqual([
      'CVE-2022-24999 qs@6.7.0 → 6.7.3',
      'CVE-2022-24999 express@4.17.1 → 4.17.3', // not qs's fixed version
      'CVE-2025-64756 glob@10.4.5 → 11.1.0',
      'CVE-2025-64756 glob@10.4.2 → 11.1.0',
      'CVE-2026-7 cross-spawn@7.0.3 → 7.1.0',
    ]);
    const express = fs[1];
    expect(express.details).toMatch(/^affected: <4\.17\.3 · files: .*express\/package\.json$/);
    expect(express.fix).toMatch(/Upgrade express to 4\.17\.3/);
    const spawn = fs[4];
    expect(spawn).toMatchObject({ severity: 'critical', score: 9.1 });
    expect(spawn.details).toBe(
      'affected: >=7.0.0,<7.1.0 · files: /usr/local/lib/node_modules/npm/node_modules/cross-spawn/package.json, /usr/local/lib/node_modules/pnpm/dist/node_modules/cross-spawn/package.json',
    );
    // the rule's first package keeps its ID, as before this change: a suppression of it still applies
    expect(express.id).toBe(fromScout({ runs: [{ ...sarif.runs[0], results: [{ ruleId: 'CVE-2022-24999' }] }] }, 'x')[0].id);
  });

  it('purls', () => {
    expect(parsePurl('pkg:apk/alpine/musl@1.2.6-r3?os_name=alpine')).toEqual({ ecosystem: 'apk', name: 'musl', version: '1.2.6-r3' });
    expect(parsePurl('pkg:npm/%40next/env@16.4.6')).toEqual({ ecosystem: 'npm', name: '@next/env', version: '16.4.6' });
    expect(parsePurl('garbage').ecosystem).toBe('?');
  });

  it('Semgrep: severity, area from the path, its display name or the first sentence as title, rule link', () => {
    const [brotli, fmt, , health] = fromSemgrep(semgrep);
    expect(brotli).toMatchObject({
      check: 'semgrep',
      severity: 'high',
      area: 'config',
      title: 'Vulnerable Node.js Version in Version File',
      location: '.nvmrc:1',
      file: '.nvmrc',
      line: 1,
    });
    expect(brotli.details).toContain('confidence HIGH');
    expect(fmt).toMatchObject({ severity: 'note', area: 'scripts', url: expect.stringContaining('semgrep.dev/r/') });
    expect(fmt.title).toBe('Detected string concatenation with a non-literal variable in a util.format / console.log function.');
    expect(fmt.fix).toMatch(/"suppressions" in scanboard\.json, not with a nosemgrep comment/);
    expect(health).toMatchObject({ severity: 'medium' });
    // "CWE-134: Use of Externally-Controlled Format String" kept as its ID
    expect(fmt.cwe).toEqual(['CWE-134']);
    expect(health.fix).toMatch(/autofix/);
    expect(fromSemgrep({ ...semgrep, results: [semgrepResult({ severity: 'CRITICAL' })] })[0].severity).toBe('critical');
    expect(fromSemgrep({ ...semgrep, results: [semgrepResult({ severity: 'SOMETHING-NEW' })] })[0].severity).toBe('medium');
  });

  it('Semgrep IDs come from the match key (stable across runs), and a repeated match still gets its own ID', () => {
    const ids = fromSemgrep(semgrep).map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.every((id) => /^semgrep-[0-9a-f]{8}$/.test(id))).toBe(true);
    // another run, another line number: same key, same ID
    expect(fromSemgrep({ ...semgrep, results: [semgrepResult({ line: 99 })] })[0].id).toBe(ids[1]);
  });

  it('gitleaks: an own secret in history must be rotated; a never-committed copy just deleted; a rule match checked', () => {
    const fs = fromGitleaks(gitleaks);
    expect(fs).toHaveLength(2 + 1);
    const [history, rule, scratch] = fs;
    expect(history).toMatchObject({ severity: 'critical', area: 'git-history', rotate: true, location: 'notes.txt:3 @ abcdef12' });
    expect(history.file).toBeUndefined(); // only at that commit: nothing to open locally
    expect(history.fix).toMatch(/rotate/);
    expect(history.cwe).toEqual(['CWE-798']); // hard-coded credentials
    expect(history.fix).toMatch(/closes once the leaked one is no longer there/); // how a rotation shows up
    expect(rule).toMatchObject({ severity: 'high', area: 'scripts', rotate: false, file: 'scripts/x.mts', line: 7 });
    expect(rule.fix).toMatch(/\.gitleaksignore/);
    expect(scratch).toMatchObject({ severity: 'critical', rotate: false });
    expect(scratch.fix).toMatch(/never committed/);
  });

  it('gitleaks: a leak in an image, located in the image its scan read', () => {
    const leak = {
      rule: 'generic-api-key',
      description: 'Generic API Key',
      own: false,
      file: 'app/.env',
      line: 2,
      fingerprint: 'x.tar!app/.env:generic-api-key:2',
    };
    const [web, worker] = fromGitleaks({
      gitleaks: '8.30.1',
      scans: [
        { scan: 'image', image: 'web:1', target: 'web', ms: 0, leaks: [leak] },
        {
          scan: 'image',
          image: 'worker:1',
          target: 'worker',
          ms: 0,
          leaks: [{ ...leak, fingerprint: 'y.tar!app/.env:generic-api-key:2' }],
        },
      ],
    });
    expect([web.location, web.area, worker.location]).toEqual(['web:1:app/.env:2', 'image', 'worker:1:app/.env:2']);
    expect(web.id).not.toBe(worker.id);
  });

  it('images: the same CVE in the same package in several images is one finding naming them all', () => {
    const web = fromScout(scout, 'web:1');
    const worker = fromScout(scout, 'worker:1');
    const merged = mergeImageFindings([
      { image: 'web:1', findings: web },
      { image: 'worker:1', findings: worker.slice(0, 1) },
    ]);
    expect(merged.map((f) => [f.id, f.location])).toEqual([
      [web[0].id, 'web:1, worker:1: apk/musl@1.2.6-r3'],
      [web[1].id, web[1].location],
    ]);
    expect(merged[0]).toMatchObject({ ...web[0], location: 'web:1, worker:1: apk/musl@1.2.6-r3' });
    // one image: as it was
    expect(mergeImageFindings([{ image: 'web:1', findings: web }])).toEqual(web);
  });

  it('SonarQube: the highest impact as severity, the area from the file, the rule page, the effort in the fix', () => {
    const [sort, , html, file, project] = fromSonarqube(sonarqube);
    expect(sort).toEqual({
      id: expect.stringMatching(/^sonarqube-[0-9a-f]{8}$/),
      check: 'sonarqube',
      severity: 'high',
      area: 'app',
      rule: 'typescript:S2871',
      title: '"Array.prototype.sort()" and "Array.prototype.toSorted()" should use a compare function',
      location: 'src/config.mts:401',
      file: 'src/config.mts',
      line: 401,
      fix: 'Change the code as the rule explains (SonarQube estimates 10min). An issue you accept is suppressed with a reason in "suppressions" in scanboard.json, not with a NOSONAR comment.',
      url: 'https://rules.sonarsource.com/typescript/RSPEC-2871/',
      details:
        'Provide a compare function that depends on "String.localeCompare", to reliably sort elements alphabetically. · reliability high',
      quality: true,
    });
    // two impacts: the higher one; no rule name: the message's first sentence
    expect(html).toMatchObject({
      severity: 'critical',
      area: 'config',
      title: 'Add "lang" and/or "xml:lang" attributes to this "<html>" element.',
      url: 'https://rules.sonarsource.com/html/RSPEC-5254/',
      details: expect.stringMatching(/ · maintainability low, reliability blocker$/),
    });
    expect(html.fix).toMatch(/^Change the code as the rule explains\. /);
    // a whole file: no line; no impact: a note
    expect(file).toMatchObject({ severity: 'note', area: 'tests', location: 'test/run.test.ts', file: 'test/run.test.ts' });
    expect(file.line).toBeUndefined();
    // the project as a whole; a severity SonarQube adds later: medium
    expect(project).toMatchObject({ severity: 'medium', area: 'config', location: 'the project as a whole', url: undefined });
    expect(project).not.toHaveProperty('file');
  });

  it('SonarQube: an issue with a security impact is a security finding, its severity from its security impacts', () => {
    const impacts = [
      { quality: 'MAINTAINABILITY', severity: 'BLOCKER' },
      { quality: 'SECURITY', severity: 'MEDIUM' },
    ] as const;
    const [vuln] = fromSonarqube({ ...sonarqube, issues: [sonarIssue({ rule: 'typescript:S5332', impacts: [...impacts] })] });
    expect(vuln).toMatchObject({
      check: 'sonarqube',
      severity: 'medium',
      details: expect.stringMatching(/ · maintainability blocker, security medium$/),
    });
    expect(isQuality(vuln)).toBe(false);
    const [bug] = fromSonarqube(sonarqube);
    expect(vuln).not.toHaveProperty('quality');
    expect(bug.quality).toBe(true);
    expect(isQuality(bug)).toBe(true);
    const s = sides({ open: [vuln, bug], suppressed: [], unused: [], expired: [], invalid: [] });
    expect(s.security.open).toEqual([vuln]);
    expect(s.quality.open).toEqual([bug]);
  });

  it('SonarQube IDs come from the code key (stable across runs), and a repeated match still gets its own ID', () => {
    const ids = fromSonarqube(sonarqube).map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);
    // the line moved, the code the same: the same ID
    expect(fromSonarqube({ ...sonarqube, issues: [sonarIssue({ line: 999 })] })[0].id).toBe(ids[0]);
    // the ID is the check's own: the same key in Semgrep is another finding
    expect(ids[0]).not.toBe(
      fromSemgrep({ ...semgrep, results: [semgrepResult({ key: '6666aaaa7777bbbb' })] })[0].id.replace('semgrep', 'sonarqube'),
    );
  });

  it('sonarRuleUrl: by rule repository; none for a repository or a key it does not know', () => {
    expect(sonarRuleUrl('python:S1192')).toBe('https://rules.sonarsource.com/python/RSPEC-1192/');
    expect(sonarRuleUrl('csharpsquid:S1118')).toBe('https://rules.sonarsource.com/csharp/RSPEC-1118/');
    expect(sonarRuleUrl('ipython:S2201')).toBe('https://rules.sonarsource.com/python/RSPEC-2201/');
    expect(sonarRuleUrl('common-ts:DuplicatedBlocks')).toBeUndefined();
    expect(sonarRuleUrl('nope:S1')).toBeUndefined();
  });

  // finding IDs are a public API (suppressions and commits refer to them): pinned as 0.2.0 computes them, the image
  // check's as 0.10.0 does (Scout's and Trivy's alike: imageKey)
  it('IDs stay as 0.2.0 computed them, for every tool', () => {
    const ids = {
      codeql: fromCodeql([codeqlFinding()]).map((f) => f.id),
      audit: fromAudit(audit, new Set(['1101'])).map((f) => f.id),
      image: fromScout(scout, 'web:local').map((f) => f.id),
      secrets: fromGitleaks(gitleaks).map((f) => f.id),
      semgrep: fromSemgrep(semgrep).map((f) => f.id),
      sonarqube: fromSonarqube(sonarqube).map((f) => f.id),
    };
    expect(ids).toMatchInlineSnapshot(`
      {
        "audit": [
          "audit-0b3b1a11",
          "audit-ea3e1361",
          "audit-c4c2d3e6",
        ],
        "codeql": [
          "codeql-8e7688a8",
        ],
        "image": [
          "image-a8ccf606",
          "image-39ccf352",
        ],
        "secrets": [
          "secrets-bbdc9f4c",
          "secrets-b47ee6fa",
          "secrets-15d02378",
        ],
        "semgrep": [
          "semgrep-78777036",
          "semgrep-dad05060",
          "semgrep-a87299d0",
          "semgrep-1543a46b",
        ],
        "sonarqube": [
          "sonarqube-99308eb4",
          "sonarqube-83d33739",
          "sonarqube-179425c1",
          "sonarqube-43af2159",
          "sonarqube-67b0db7b",
        ],
      }
    `);
  });
});

describe('suppressions', () => {
  const findings = [...fromCodeql([codeqlFinding()]), ...fromGitleaks(gitleaks)];
  const [codeqlId, rotateId] = [findings[0].id, findings[1].id];
  const all = new Set(['codeql', 'secrets'] as const);
  const reason = 'Pattern only matches our own config keys; not a hostname check.';

  it('a justified suppression moves the finding out of the open list', () => {
    const s = applySuppressions(findings, [{ id: codeqlId, reason }], '2026-11-28', all);
    expect(s.open.map((f) => f.id)).not.toContain(codeqlId);
    expect(s.suppressed.map((x) => x.finding.id)).toEqual([codeqlId]);
  });

  it('no reason, a token reason, a bad ID or a bad date: ignored and reported', () => {
    const s = applySuppressions(
      findings,
      [
        { id: codeqlId, reason: 'fp' },
        { id: 'whatever', reason },
        { id: codeqlId, reason, expires: 'next year' },
      ],
      '2026-11-28',
      all,
    );
    expect(s.suppressed).toEqual([]);
    expect(s.invalid.map((x) => x.problem)).toEqual([expect.stringMatching(/reason/), 'not a finding ID', expect.stringMatching(/YYYY/)]);
  });

  it('an expired suppression no longer applies', () => {
    const s = applySuppressions(findings, [{ id: codeqlId, reason, expires: '2026-11-27' }], '2026-11-28', all);
    expect(s.open.map((f) => f.id)).toContain(codeqlId);
    expect(s.expired).toHaveLength(1);
  });

  it('a secret to rotate cannot be suppressed', () => {
    const s = applySuppressions(findings, [{ id: rotateId, reason }], '2026-11-28', all);
    expect(s.open.map((f) => f.id)).toContain(rotateId);
  });

  it('an entry matching nothing is unused, unless its check has not run', () => {
    const gone = { id: 'audit-0000beef', reason };
    expect(applySuppressions(findings, [gone], '2026-11-28', all).unused).toEqual([]);
    expect(applySuppressions(findings, [gone], '2026-11-28', new Set(['audit'] as const)).unused).toEqual([gone]);
  });
});

describe('escalations', () => {
  const findings = [...fromCodeql([codeqlFinding()]), ...fromGitleaks(gitleaks)];
  const [codeqlId, rotateId] = [findings[0].id, findings[1].id];
  const all = new Set(['codeql', 'secrets'] as const);
  const rotate = { id: rotateId, action: 'rotate the API key: it was committed in abc1234', owner: 'platform team', since: '2026-12-17' };

  it('an entry for a current finding applies, whether the finding is open or suppressed; the finding stays where it was', () => {
    const e = applyEscalations(findings, [rotate, { id: codeqlId, action: 'decide on the upgrade', since: '2026-12-01' }], all);
    expect([...e.byId.keys()]).toEqual([rotateId, codeqlId]);
    expect(e.unused).toEqual([]);
    expect(e.invalid).toEqual([]);
    // escalating changes neither list: the rotate finding stays open, the suppressed one suppressed
    const s = applySuppressions(
      findings,
      [{ id: codeqlId, reason: 'no fixed version yet: accepted until the release' }],
      '2026-12-17',
      all,
    );
    expect(s.open.map((f) => f.id)).toContain(rotateId);
    expect(s.suppressed.map((x) => x.finding.id)).toEqual([codeqlId]);
  });

  it('a bad ID, no action, a bad date or an empty owner: ignored and reported', () => {
    const e = applyEscalations(
      findings,
      [
        { id: 'whatever', action: 'rotate the key now', since: '2026-12-17' },
        { id: rotateId, action: 'rotate', since: '2026-12-17' },
        { id: rotateId, action: 'rotate the key now', since: 'today' },
        { id: rotateId, action: 'rotate the key now', owner: ' ', since: '2026-12-17' },
      ],
      all,
    );
    expect(e.byId.size).toBe(0);
    expect(e.invalid.map((x) => x.problem)).toEqual([
      'not a finding ID',
      expect.stringMatching(/action must say what a person has to do/),
      'since must be YYYY-MM-DD',
      expect.stringMatching(/owner/),
    ]);
  });

  it('an entry matching nothing is unused, unless its check has not run', () => {
    const gone = { id: 'audit-0000beef', action: 'accept the risk or replace the package', since: '2026-12-17' };
    expect(applyEscalations(findings, [gone], all).unused).toEqual([]);
    expect(applyEscalations(findings, [gone], new Set(['audit'] as const)).unused).toEqual([gone]);
  });

  it('the report: a mark on the finding, its line in the details, the Escalated section, and the problems', () => {
    const s = applySuppressions(findings, [], '2026-12-17', all);
    s.escalations = applyEscalations(
      findings,
      [rotate, { id: 'secrets-0000beef', action: 'rotate the old key', since: '2026-12-01' }, { id: 'x', action: 'y', since: 'z' }],
      all,
    );
    const md = renderReport({}, s, { generatedAt: 0, rootFromReport: '../..', checks: ['codeql', 'secrets'] });
    expect(md).toContain(`| [${rotateId}](#${rotateId}) 👤 |`);
    expect(md).toContain('**👤 1 escalated**, waiting for a person');
    expect(md).toContain('- **Escalated:** on 2026-12-17, waiting for platform team: rotate the API key: it was committed in abc1234');
    expect(md).toContain('## Escalated (1)');
    expect(md).toMatch(
      new RegExp(
        `\\| ${rotateId} \\| .* \\| platform team \\| 2026-12-17 \\| rotate the API key: it was committed in abc1234 \\| open \\|`,
      ),
    );
    expect(md).toContain('## Problems in scanboard.json');
    expect(md).toContain('- `secrets-0000beef` (escalation): matches no current finding (fixed, or the code changed): remove it');
    expect(md).toContain('- `x` (escalation): ignored, not a finding ID');
    // none: no section, no mark
    const plain = renderReport({}, applySuppressions(findings, [], '2026-12-17', all), { generatedAt: 0, rootFromReport: '../..' });
    expect(plain).not.toContain('Escalated');
    expect(plain).not.toContain('👤');
  });
});

describe('priority and report', () => {
  const f = (o: Partial<SecurityFinding>): SecurityFinding => ({
    id: 'x-00000000',
    check: 'codeql',
    severity: 'medium',
    area: 'app',
    rule: 'r',
    title: 't',
    location: 'l',
    fix: 'f',
    ...o,
  });

  it('severity first, then the running app before dev tooling, then the score', () => {
    const list = [
      f({ id: 'tests-high', severity: 'high', area: 'tests' }),
      f({ id: 'app-medium', area: 'app' }),
      f({ id: 'app-high-low-score', severity: 'high', area: 'app', score: 7 }),
      f({ id: 'app-high', severity: 'high', area: 'app', score: 8.8 }),
      f({ id: 'critical-dev', severity: 'critical', area: 'dev-dependency' }),
    ];
    expect(list.sort(byPriority).map((x) => x.id)).toEqual(['critical-dev', 'app-high', 'app-high-low-score', 'tests-high', 'app-medium']);
  });

  it('the report: checks, open findings with links and fixes, suppressed with reasons, problems; Markdown escaped', () => {
    const open = [
      f({ id: 'codeql-11111111', title: 'Bad | pipe <b>', file: 'src/a.ts', line: 3, location: 'src/a.ts:3', severity: 'high' }),
      f({ id: 'secrets-22222222', check: 'secrets', severity: 'critical', rotate: true, location: 'x:1 @ abc' }),
    ];
    const suppressed = [
      { finding: f({ id: 'audit-33333333', check: 'audit' }), suppression: { id: 'audit-33333333', reason: 'Dev only, never shipped' } },
    ];
    const results: Partial<Record<'codeql' | 'audit', CheckResult>> = {
      codeql: { check: 'codeql', status: 'findings', target: 'sources', ranAt: 0, commit: 'aaa', ms: 1000, findings: open },
      audit: { check: 'audit', status: 'skipped', reason: 'offline', target: 'deps', ranAt: 0, commit: 'bbb', ms: 5, findings: [] },
    };
    const md = renderReport(
      results,
      { open, suppressed, unused: [{ id: 'image-44444444', reason: 'x'.repeat(30) }], expired: [], invalid: [] },
      { generatedAt: 0, commit: 'aaa', dirty: false, rootFromReport: '../..' },
    );
    expect(md).toContain('[src/a.ts:3](../../src/a.ts#L3)');
    expect(md).toContain('Bad \\| pipe &lt;b&gt;');
    expect(md).toContain('🔑 1 secret(s) to rotate');
    expect(md).toContain('⏭ skipped: offline');
    expect(md).toMatch(/bbb ⚠️/); // ran on another commit
    expect(md).toContain('Dev only, never shipped');
    expect(md).toContain('`image-44444444`: matches no current finding');
    expect(md).toContain('— not run yet'); // image, secrets
    // only the checks the report covers (the configured ones, and any named or running)
    const only = renderReport(
      results,
      { open: [], suppressed: [], unused: [], expired: [], invalid: [] },
      { generatedAt: 0, rootFromReport: '../..', checks: ['codeql'] },
    );
    expect(only).toContain(`| ${CHECK_NAMES.codeql.label} |`);
    expect(only).not.toContain('container image');
  });

  it('a running check: noted at the top, and "running since" under its last run (or under nothing yet)', () => {
    const results: Partial<Record<'codeql', CheckResult>> = {
      codeql: { check: 'codeql', status: 'clean', target: 'sources', ranAt: 0, commit: 'aaa', ms: 1000, findings: [] },
    };
    const since = new Date(2026, 10, 29, 13, 5, 0).getTime();
    const md = renderReport(
      results,
      { open: [], suppressed: [], unused: [], expired: [], invalid: [] },
      { generatedAt: 0, commit: 'aaa', dirty: false, rootFromReport: '../..', running: { codeql: since, semgrep: since } },
    );
    expect(md).toContain(`**⏳ Running:** ${CHECK_NAMES.semgrep.label}, ${CHECK_NAMES.codeql.label}.`);
    expect(md).toMatch(new RegExp(`\\| ${CHECK_NAMES.codeql.label} \\|.*<br>⏳ running since 13:05:00 \\|`));
    expect(md).toMatch(new RegExp(`\\| ${CHECK_NAMES.semgrep.label} \\| — \\| — not run yet \\| —<br>⏳ running since 13:05:00 \\|`));
    expect(
      renderReport(
        results,
        { open: [], suppressed: [], unused: [], expired: [], invalid: [] },
        { generatedAt: 0, rootFromReport: '../..' },
      ),
    ).not.toContain('⏳');
  });

  it('a gitleaks finding never carries more than the rule, place and fingerprint', () => {
    const json = JSON.stringify(fromGitleaks(gitleaks));
    for (const k of ['Secret', 'Match', 'secret"', 'match"']) expect(json).not.toContain(k);
  });
});

describe('code quality', () => {
  const none = { unused: [], expired: [], invalid: [] };
  const quality = fromSonarqube(sonarqube);
  const sec = {
    id: 'semgrep-11111111',
    check: 'semgrep',
    severity: 'low',
    area: 'app',
    rule: 'r',
    title: 'XSS',
    location: 'src/x.ts:1',
    fix: 'f',
  } as const;
  const results: Partial<Record<'semgrep' | 'sonarqube', CheckResult>> = {
    semgrep: { check: 'semgrep', status: 'findings', target: 'sources', ranAt: 0, ms: 1, findings: [sec] },
    sonarqube: {
      check: 'sonarqube',
      status: 'findings',
      target: '8201 lines of code',
      ranAt: 0,
      ms: 1,
      findings: quality,
      quality: {
        measures: {
          ncloc: 8201,
          functions: 400,
          complexity: 1200,
          cognitiveComplexity: 800,
          duplicatedLinesDensity: 1.4,
          duplicatedBlocks: 7,
          technicalDebtMinutes: 1100,
          debtRatio: 0.4,
          ratings: { maintainability: 'A', reliability: 'D', security: 'B' },
          languages: { web: 66, ts: 8116 },
          coverage: 62.5,
          linesToCover: 4000,
          uncoveredLines: 1500,
        },
        mostComplex: [{ file: 'src/run.mts', value: 120 }],
        mostDuplicated: [{ file: 'src/a b.ts', value: 30 }],
        coverageReports: [{ path: 'coverage/lcov.info', files: 40, changedSince: 0 }],
      },
    },
  };

  it('sides: security apart from quality, open and suppressed', () => {
    const s = sides({
      open: [sec, quality[0]],
      suppressed: [{ finding: quality[1], suppression: { id: quality[1].id, reason: 'x' } }],
      ...none,
    });
    expect(s.security).toEqual({ open: [sec], suppressed: [] });
    expect(s.quality.open).toEqual([quality[0]]);
    expect(s.quality.suppressed.map((x) => x.finding)).toEqual([quality[1]]);
  });

  it('the measures: ratings, sizes, per function, duplication, debt in 8-hour days, coverage; missing ones left out', () => {
    const q = results.sonarqube!.quality!;
    expect(measureRows(q.measures, q.coverageReports)).toEqual([
      { label: 'Maintainability rating', value: 'A', rating: 'A' },
      { label: 'Reliability rating', value: 'D', rating: 'D' },
      { label: 'Security rating', value: 'B', rating: 'B' },
      { label: 'Lines of code', value: '8,201 (ts 8,116 · web 66)' },
      { label: 'Functions', value: '400' },
      { label: 'Cyclomatic complexity', value: '1,200 (3.0 per function)' },
      { label: 'Cognitive complexity', value: '800 (2.0 per function)' },
      { label: 'Duplicated lines', value: '1.4% (7 duplicated block(s))' },
      { label: 'Technical debt', value: '2d 2h (0.4% of the time to write the code)' },
      { label: 'Coverage', value: '62.5%, 2,500 of 4,000 lines (from coverage/lcov.info)' },
    ]);
    // results from before coverage: no row
    expect(measureRows(q.measures).map((r) => r.label)).not.toContain('Coverage');
    expect(measureRows({ complexity: 5, ratings: {}, languages: {} })).toEqual([{ label: 'Cyclomatic complexity', value: '5' }]);
    expect([0, 45, 60, 320, 480, 545].map(fmtDebt)).toEqual(['0min', '45min', '1h', '5h 20min', '1d', '1d 1h']);
  });

  it('Markdown: open findings and their count are security only; a Code quality section with the measures and its findings', () => {
    const md = renderReport(results, { open: [sec, ...quality], suppressed: [], ...none }, { generatedAt: 0, rootFromReport: '../..' });
    const [security, rest] = md.split('## Code quality');
    expect(security).toContain('## Open findings (1)');
    expect(security).toContain('🟥 0 critical · 🟧 0 high · 🟨 0 medium · 🟦 1 low · ⬜ 0 note');
    expect(security).not.toMatch(/\| \[sonarqube-/);
    expect(rest).toContain(`### Measures (${CHECK_NAMES.sonarqube.label})`);
    expect(rest).toContain('| Reliability rating | D |');
    expect(rest).toContain('| Coverage | 62.5%, 2,500 of 4,000 lines (from coverage/lcov.info) |');
    expect(rest).toContain('| [src/run.mts](../../src/run.mts) | 120 |');
    expect(rest).toContain('| [src/a b.ts](../../src/a%20b.ts) | 30 |');
    expect(rest).toContain(`### Open quality findings (${quality.length})`);
    expect(rest).toContain(`#### Details`);
    expect(rest).toContain(`##### ${quality[0].id}`);
    // no quality check run and no quality findings: no section
    expect(
      renderReport({ semgrep: results.semgrep }, { open: [sec], suppressed: [], ...none }, { generatedAt: 0, rootFromReport: '../..' }),
    ).not.toContain('Code quality');
  });
});

describe('other languages', () => {
  it('areas: python test files by name; "./" takes what no other prefix matched', () => {
    const areas = { app: ['./'], scripts: ['scripts/'], tests: ['tests/'] };
    expect(
      ['pkg/api.py', 'scripts/seed.py', 'tests/x.py', 'pkg/test_api.py', 'pkg/api_test.py', 'conftest.py'].map((f) => areaOfFile(f, areas)),
    ).toEqual(['app', 'scripts', 'tests', 'tests', 'tests', 'tests']);
    expect(areaOfFile('pkg/api.py')).toBe('config'); // the node defaults: no "./"
  });

  it('CodeQL help links by the language of the rule', () => {
    expect(codeqlHelp('py/sql-injection')).toBe('https://codeql.github.com/codeql-query-help/python/py-sql-injection/');
    expect(codeqlHelp('cs/sql-injection')).toBe('https://codeql.github.com/codeql-query-help/csharp/cs-sql-injection/');
    expect(codeqlHelp('js/xss')).toBe('https://codeql.github.com/codeql-query-help/javascript/js-xss/');
  });
});

describe('audit from several projects', () => {
  const all = fromAudit(audit, new Set(['1101']));
  const part = (o: Partial<AuditPart>): AuditPart => ({ project: 'node .', target: 'dependencies in pnpm-lock.yaml', findings: [], ...o });

  it('one project: as 0.2.0 reported it', () => {
    const r = mergeAudit([part({ tool: 'pnpm 12', report: '.scanboard/security/audit.json', findings: all })]);
    expect(r).toEqual({
      status: 'findings',
      reason: undefined,
      target: 'dependencies in pnpm-lock.yaml',
      tool: 'pnpm 12',
      report: '.scanboard/security/audit.json',
      findings: all,
    });
    expect(mergeAudit([part({ tool: 'pnpm 12' })]).status).toBe('clean');
  });

  it('the same finding from two projects is one, production if either says so', () => {
    const dev = all.find((f) => f.area === 'dev-dependency')!;
    const asProd = { ...dev, area: 'prod-dependency' as const, package: { ...dev.package!, via: ['other'] } };
    const r = mergeAudit([part({ findings: [structuredClone(dev)] }), part({ project: 'node web', findings: [asProd] })]);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatchObject({ id: dev.id, area: 'prod-dependency' });
    expect(r.findings[0].package?.via).toEqual(expect.arrayContaining(['other']));
  });

  it("a project that couldn't be audited: the others still count, the problem is the reason; all failed: an error", () => {
    const r = mergeAudit([
      part({ findings: all }),
      part({ project: 'python worker', target: 'worker', problem: 'python worker: uv not found' }),
    ]);
    expect(r).toMatchObject({
      status: 'findings',
      reason: 'python worker: uv not found',
      target: 'dependencies in pnpm-lock.yaml, worker',
    });
    expect(r.findings).toEqual(all);
    expect(mergeAudit([part({ problem: 'a' }), part({ problem: 'b' })])).toMatchObject({ status: 'error', reason: 'a; b', findings: [] });
    expect(mergeAudit([])).toMatchObject({ status: 'skipped' });
  });

  it('a project left unchecked (a WordPress site: no feed) is in the reason, never clean: alone, the check is skipped', () => {
    const wp = part({ project: 'wordpress .', target: 'WordPress at .: core 6.8.2, 3 plugins', unchecked: 'wordpress .: not checked' });
    expect(mergeAudit([wp])).toEqual({
      status: 'skipped',
      reason: 'wordpress .: not checked',
      target: 'WordPress at .: core 6.8.2, 3 plugins',
      findings: [],
    });
    // with a project audited clean: clean is that one's, the reason says what wasn't checked
    expect(mergeAudit([part({ tool: 'pnpm 12' }), wp])).toMatchObject({
      status: 'clean',
      reason: 'wordpress .: not checked',
      tool: 'pnpm 12',
    });
    // with one that failed: an error, both said
    expect(mergeAudit([part({ problem: 'node .: no lockfile' }), wp])).toMatchObject({
      status: 'error',
      reason: 'node .: no lockfile; wordpress .: not checked',
    });
  });
});
